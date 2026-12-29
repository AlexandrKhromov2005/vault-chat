"""Independent HTTPS client for a reviewed real endpoint and dedicated test room.

Run on the trusted separate observer, not the migration host. It never trusts
an HTTP redirect, certificate error or timeout as a negative TLS observation;
credentials stay on the observer and receipts contain only challenge hashes.
A caller must retain endpoint/probe identity and challenge before the fence.
No automatic send retry, no production CLI, no activation or marker writer.
"""
from dataclasses import dataclass, field
import copy
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.parse import urlencode
import uuid

from scripts.vps import cnpg_nats_real_edge as e, cnpg_nats_real_migration as m

MAX_JSON = 1024 * 1024
MAX_ATTACHMENT = 16 * 1024 * 1024
MAX_PAGES = 10
TIMEOUT = 15


class ProbeError(RuntimeError):
    """Never include response body, token, password or endpoint in errors."""


def require(value, message):
    if not value:
        raise ProbeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value
    except (ValueError, AttributeError, TypeError):
        return False


def _pairs(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'duplicate outside JSON field');result[key]=value
    return result


def _digest(value):
    return type(value) is str and m.j.SHA.fullmatch(value) is not None


@dataclass(frozen=True)
class Endpoint:
    address: str
    server_name: str

    def __post_init__(self):
        try:
            require(str(ipaddress.ip_address(self.address)) == self.address, 'canonical endpoint IP required')
        except (ValueError, TypeError):
            raise ProbeError('canonical endpoint IP required') from None
        try:
            require(str(ipaddress.ip_address(self.server_name)) == self.server_name, 'canonical TLS name required')
        except (ValueError, TypeError):
            require(type(self.server_name) is str and len(self.server_name)<=253 and
                    all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                        for label in self.server_name.split('.')), 'canonical TLS name required')


@dataclass(frozen=True)
class TestRoom:
    """Only a dedicated synthetic canary account and room on the owned service."""
    user_id: str
    room_id: str
    old_message_id: str
    attachment_id: str
    new_client_id: str
    new_text: str = field(repr=False)

    def __post_init__(self):
        require(all(_uuid(v) for v in (self.user_id,self.room_id,self.old_message_id,self.attachment_id,self.new_client_id)) and
                type(self.new_text) is str and 0 < len(self.new_text.encode('utf-8')) <= 512,
                'exact dedicated canary IDs and bounded new text required')


@dataclass(frozen=True)
class Credentials:
    email: str = field(repr=False)
    password: str = field(repr=False)

    def __post_init__(self):
        require(type(self.email) is str and 0<len(self.email)<=254 and type(self.password) is str and
                0<len(self.password)<=1024,'dedicated canary credentials required')


class Probe:
    def __init__(self, *, endpoint, ca_pem, nonce, room, challenge):
        require(type(endpoint) is Endpoint and type(room) is TestRoom and type(challenge) is e.Challenge and
                type(ca_pem) is str and 0<len(ca_pem)<=256*1024 and _digest(nonce) and
                all(_digest(v) for v in (challenge.old_message_sha256,challenge.attachment_sha256,challenge.new_message_sha256)) and
                sha(room.new_text.encode())==challenge.new_message_sha256 and
                challenge.old_message_sha256!=challenge.new_message_sha256,
                'exact prebound endpoint, CA, canary and challenge required')
        try:
            self._ctx=ssl.create_default_context(cadata=ca_pem)
            self._ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        except (OSError,ValueError,ssl.SSLError):
            raise ProbeError('invalid approved CA') from None
        self.endpoint,self.room,self.challenge=endpoint,room,challenge
        self.probe_id=sha(m.private._canonical({'address':endpoint.address,'name':endpoint.server_name,
                 'port':443,'ca_sha256':sha(ca_pem.encode()),'nonce':nonce}))
        self._pin=(endpoint,room,challenge,self.probe_id)
        self._baseline=None
        self._fenced=False
        self._prepared=False
        self._attempted=False
        self._accepted_message_id=None
        self._accepted_token=None

    @staticmethod
    def _now(): return datetime.now(timezone.utc)

    def _guard(self):
        require((self.endpoint,self.room,self.challenge,self.probe_id)==self._pin, 'outside probe identity changed')

    def _tcp(self):
        self._guard()
        # Numeric IP, exact single reviewed address, no DNS or proxy fallback.
        return socket.create_connection((self.endpoint.address,443), timeout=TIMEOUT)

    def _tls(self, raw):
        try:
            require(self._ctx.verify_mode==ssl.CERT_REQUIRED and self._ctx.check_hostname,
                    'approved TLS verification context changed')
            return self._ctx.wrap_socket(raw,server_hostname=self.endpoint.server_name)
        except (OSError,ValueError,ProbeError):
            raw.close()
            raise ProbeError('outside TLS verification inconclusive') from None

    def _request(self, method, path, *, token=None, data=None, limit=MAX_JSON):
        require(method in ('GET','POST') and path.startswith('/') and 0<limit<=MAX_ATTACHMENT,
                'invalid bounded outside request')
        connection=http.client.HTTPConnection(self.endpoint.server_name,port=443,timeout=TIMEOUT)
        end=time.monotonic()+TIMEOUT
        response=None
        try:
            connection.sock=self._tls(self._tcp())
            headers={'Connection':'close','Accept-Encoding':'identity','Cache-Control':'no-cache'}
            if token is not None:
                require(type(token) is str and 0<len(token)<=16384 and not any(c.isspace() for c in token),
                        'invalid canary session')
                headers['Authorization']='Bearer '+token
            body=None
            if data is not None:
                body=json.dumps(data,ensure_ascii=True,separators=(',',':')).encode()
                headers['Content-Type']='application/json'
            connection.request(method,path,body=body,headers=headers)
            response=connection.getresponse()
            require(response.status==200,'outside HTTP response not accepted (no redirect)')
            require(response.getheader('Content-Encoding') in (None,'identity'),'unexpected encoded response')
            length=response.getheader('Content-Length')
            if length is not None:
                require(re.fullmatch(r'[0-9]{1,10}',length) is not None and int(length)<=limit,
                        'invalid or oversized outside response length')
                require(response.getheader('Transfer-Encoding') is None,'ambiguous outside response framing')
            out=bytearray()
            while True:
                require(time.monotonic()<end,'outside response deadline exceeded')
                part=response.read1(min(65536,limit+1-len(out)))
                if not part: break
                out.extend(part)
                require(len(out)<=limit,'outside response exceeds bound')
            require(length is None or len(out)==int(length),'incomplete outside response')
            return bytes(out)
        except (OSError,http.client.HTTPException,ValueError):
            raise ProbeError('outside HTTPS request failed or ambiguous') from None
        finally:
            if response is not None:response.close()
            connection.close()

    def _json(self,*args,**kwargs):
        try:
            value=json.loads(self._request(*args,**kwargs),object_pairs_hook=_pairs)
            require(type(value) is dict,'unexpected outside JSON response')
            return value
        except (ValueError,TypeError,UnicodeDecodeError):
            raise ProbeError('invalid outside JSON response') from None

    def _login(self, credentials):
        require(type(credentials) is Credentials,'dedicated canary credentials required')
        value=self._json('POST','/api/v1/auth/login',data={'email':credentials.email,'password':credentials.password})
        token=value.get('access_token');kind=value.get('token_type')
        require(value.get('user_id')==self.room.user_id and type(kind) is str and kind.lower()=='bearer' and
                type(token) is str and 0<len(token)<=16384 and not any(c.isspace() for c in token),
                'outside canary account or session differs')
        return token

    @property
    def _messages(self): return '/api/v1/rooms/'+self.room.room_id+'/messages'

    def _history(self, token):
        cursor='';seen=set();rows=[];ids=set()
        for _ in range(MAX_PAGES):
            query={'limit':'100'}
            if cursor:query['cursor']=cursor
            page=self._json('GET',self._messages+'?'+urlencode(query),token=token)
            batch, cursor=page.get('messages'),page.get('next_cursor')
            require(type(batch) is list and len(batch)<=100 and type(cursor) is str and len(cursor)<=128,
                    'invalid bounded canary history')
            for row in batch:
                require(type(row) is dict and row.get('room_id')==self.room.room_id and _uuid(row.get('message_id')) and
                        row['message_id'] not in ids,'outside canary room/message identity differs')
                ids.add(row['message_id']);rows.append(row)
            if not cursor:return rows
            require(cursor not in seen and bool(batch),'canary history cursor loop or empty page')
            seen.add(cursor)
        raise ProbeError('dedicated canary room exceeds history bound')

    def _message(self,row,expected,*,new=False):
        text=row.get('text')
        require(type(text) is str and sha(text.encode())==expected and not row.get('deleted_at') and
                not row.get('encrypted_envelope') and type(row.get('sequence')) is int and row['sequence']>0,
                'outside canary message data differs')
        if new:
            require(row.get('sender_id')==self.room.user_id and row.get('client_message_id')==self.room.new_client_id and
                    row.get('room_id')==self.room.room_id and _uuid(row.get('message_id')) and not row.get('attachment_ids'),
                    'outside new canary message identity differs')
        else:
            require(row.get('message_id')==self.room.old_message_id and
                    type(row.get('attachment_ids')) is list and self.room.attachment_id in row['attachment_ids'],
                    'outside old canary message or attachment binding differs')

    def _old(self, rows, token):
        matches=[row for row in rows if row['message_id']==self.room.old_message_id]
        require(len(matches)==1,'exact old canary message missing')
        self._message(matches[0],self.challenge.old_message_sha256)
        attachment=self._request('GET','/api/v1/files/'+self.room.attachment_id+'/content',token=token,limit=MAX_ATTACHMENT)
        require(sha(attachment)==self.challenge.attachment_sha256,'outside canary attachment digest differs')

    def _new_rows(self, rows):
        return [row for row in rows if row.get('client_message_id')==self.room.new_client_id]

    def prepare(self, credentials):
        """Positive baseline and exact old data before any edge fence, no send."""
        self._guard()
        require(not self._prepared and not self._attempted,'outside baseline already prepared')
        self._request('GET','/ready');token=self._login(credentials);rows=self._history(token)
        self._old(rows,token);require(not self._new_rows(rows),'new canary ID already exists')
        self._request('GET','/ready');self._baseline=self._now();self._prepared=True
        return m.OutsideFence(self.probe_id,self._baseline,True)

    def observe_fence(self):
        self._guard()
        require(self._prepared and self._baseline is not None,'independent positive baseline missing')
        try: raw=self._tcp()
        except ConnectionRefusedError:
            self._fenced=True
            return m.OutsideFence(self.probe_id,self._now(),False)
        except OSError:
            raise ProbeError('outside TCP reachability inconclusive') from None
        tls=self._tls(raw)
        try: return m.OutsideFence(self.probe_id,self._now(),True)
        finally: tls.close()

    def accept(self, credentials):
        """Verify old data, send exact canary once, and independently read it back."""
        self._guard()
        require(self._prepared and self._fenced and not self._attempted,'outside send already attempted or missing baseline/fence')
        self._request('GET','/ready');token=self._login(credentials);rows=self._history(token)
        self._old(rows,token);require(not self._new_rows(rows),'new canary ID already exists')
        self._attempted=True
        new=self._json('POST',self._messages,token=token,data={'client_message_id':self.room.new_client_id,
                         'text':self.room.new_text,'attachment_ids':[]})
        self._message(new,self.challenge.new_message_sha256,new=True)
        rows=self._history(token);self._old(rows,token);found=self._new_rows(rows)
        require(len(found)==1 and found[0]['message_id']==new['message_id'],'new canary send not independently read back')
        self._message(found[0],self.challenge.new_message_sha256,new=True)
        self._request('GET','/ready')
        self._accepted_message_id=new['message_id']
        # Reuse the already validated dedicated client session for read-only
        # per-Gateway checks. Repeated password logins consume the shared
        # credential quota and create needless sessions during cutover.
        self._accepted_token=token
        return e.ExternalAcceptance(self.probe_id,self._now(),True,200,self.challenge.old_message_sha256,
                                   self.challenge.attachment_sha256,self.challenge.new_message_sha256)

    def confirm_accepted(self, credentials, *, retain_for_gateway=False):
        """Fresh independent read; optionally retain only this accepted TLS session."""
        self._guard()
        require(self._prepared and self._attempted and self._accepted_message_id is not None and type(retain_for_gateway) is bool,
                'previously accepted exact canary required')
        if retain_for_gateway:self._accepted_token=None
        self._request('GET','/ready');token=self._login(credentials);rows=self._history(token)
        self._old(rows,token);found=self._new_rows(rows)
        require(len(found)==1 and found[0]['message_id']==self._accepted_message_id,
                'previously accepted outside message identity differs')
        self._message(found[0],self.challenge.new_message_sha256,new=True)
        self._request('GET','/ready')
        if retain_for_gateway:self._accepted_token=token
        return e.ExternalAcceptance(self.probe_id,self._now(),True,200,self.challenge.old_message_sha256,
                                    self.challenge.attachment_sha256,self.challenge.new_message_sha256)

    def read_gateway(self, pod, open_verified_socket):
        """Direct TLS canary read over a separately authenticated Pod tunnel.

        The trusted independent transport must bind every opened socket to the
        exact namespace/name/UID, not a Service/HAProxy. This method retains
        the original reviewed TLS name/CA, verifies the identical accepted
        message ID from the outside send, and cannot send another message.
        The accepted client token is kept in observer memory only; no new login.
        """
        self._guard()
        require(self._accepted_message_id is not None and type(self._accepted_token) is str and
                bool(self._accepted_token) and type(pod) is m.q.PodIdentity and
                m.identity.matches(m.j.UID,pod.uid) and m.identity.matches(m.j.VOLUME,pod.name) and
                pod.name.startswith('gateway-') and callable(open_verified_socket),
                'exact accepted canary and independently pinned direct Gateway transport required')
        reader=copy.copy(self)
        def direct():
            value=open_verified_socket(pod)
            if not isinstance(value,socket.socket):
                raise ProbeError('verified direct Gateway socket required')
            return value
        reader._tcp=direct
        reader._request('GET','/ready');token=self._accepted_token;rows=reader._history(token)
        reader._old(rows,token);found=reader._new_rows(rows)
        require(len(found)==1 and found[0]['message_id']==self._accepted_message_id,
                'direct Gateway did not return exact outside accepted message identity')
        reader._message(found[0],self.challenge.new_message_sha256,new=True)
        reader._request('GET','/ready')
        return m.pair.GatewayRead(pod.uid,self._now(),200,self.challenge.old_message_sha256,
                                  self.challenge.attachment_sha256,self.challenge.new_message_sha256)
