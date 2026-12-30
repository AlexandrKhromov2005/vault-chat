"""Explicit rclone offsite publication of a verified native SIEM bundle.

Uses the caller's existing authorized SFTP/S3 remote and private rclone config,
scoped only to <backup-root>/siem/<backup-id>. It does not choose a destination,
modify configuration, prune backups, or expose a plaintext log archive.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading

from scripts.vps import backup_config,siem_backup_receipt as receipt,siem_bundle_offsite as offsite,siem_bundle_verify as verify

MAX_LIST=65536


class RcloneTransfer:
    def __init__(self, remote: str, config: str, backup_id: str, *, binary: str='rclone'):
        self.destination=offsite.scoped_destination(remote,backup_id)
        self.config=os.path.abspath(config)
        with verify._open_private(self.config) as file:
            self.initial=verify._fingerprint(os.fstat(file.fileno()))
        backup_config.validate(remote,self.config)
        self.prefix=[binary,'--config',self.config]
        self._check_config()

    def _check_config(self):
        with verify._open_private(self.config) as f:
            if verify._fingerprint(os.fstat(f.fileno()))!=self.initial:
                raise offsite.OffsiteError('offsite configuration changed during publication')

    def _path(self,remote: str,*,directory=False):
        allowed={self.destination} if directory else {self.destination+'/'+n for n in (*offsite.FILES,offsite.COMPLETE)}
        if remote not in allowed:raise offsite.OffsiteError('rclone destination outside approved SIEM backup scope')
        self._check_config()

    def list_names(self,destination):
        self._path(destination,directory=True)
        p=subprocess.Popen([*self.prefix,'lsjson',destination,'--max-depth','1','--no-mimetype','--no-modtime'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        timer=threading.Timer(30,p.kill);timer.daemon=True;timer.start()
        try:
            raw=p.stdout.read(MAX_LIST+1)
            if len(raw)>MAX_LIST:raise offsite.OffsiteError('offsite inventory exceeds bound')
            code=p.wait(timeout=5)
            if code==3:return set()  # rclone's directory-not-found exit code
            if code!=0:raise offsite.OffsiteError('offsite inventory unavailable')
            data=json.loads(raw);names=set()
            if type(data) is not list:raise offsite.OffsiteError('invalid offsite inventory')
            for item in data:
                if type(item) is not dict or item.get('Path')!=item.get('Name') or not isinstance(item.get('Name'),str) or item['Name'] in names:
                    raise offsite.OffsiteError('unexpected offsite inventory entry')
                names.add(item['Name'])
                if item.get('IsDir') is not False:raise offsite.OffsiteError('unexpected directory in offsite backup')
            return names
        finally:
            timer.cancel()
            if p.poll() is None:p.kill();p.wait()
            p.stdout.close();self._check_config()

    def copy_immutable(self,local,remote):
        self._path(remote)
        # Pass an already-open descriptor. Following this specific procfs link
        # does not follow a mutable user pathname supplied by the bundle.
        fd=local.fileno();local.seek(0)
        proc=subprocess.run([*self.prefix,'copyto','--immutable','--checksum','--copy-links',f'/proc/self/fd/{fd}',remote],
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,pass_fds=(fd,),
                            timeout=receipt.MAX_BACKUP_SECONDS,start_new_session=True)
        if proc.returncode!=0:raise offsite.OffsiteError('immutable offsite copy failed')
        self._check_config()

    def read_digest(self,remote,*,max_bytes):
        self._path(remote)
        if type(max_bytes) is not int or not 1<=max_bytes<=receipt.MAX_ARTIFACT_BYTES:
            raise offsite.OffsiteError('invalid offsite readback bound')
        p=subprocess.Popen([*self.prefix,'cat',remote],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        timer=threading.Timer(receipt.MAX_BACKUP_SECONDS,p.kill);timer.daemon=True;timer.start()
        size=0;h=hashlib.sha256()
        try:
            while True:
                data=p.stdout.read(min(1024*1024,max_bytes-size+1))
                if not data:break
                size+=len(data)
                if size>max_bytes:raise offsite.OffsiteError('offsite readback exceeds expected size')
                h.update(data)
            if p.wait(timeout=30)!=0:raise offsite.OffsiteError('offsite readback failed')
            return size,h.hexdigest()
        finally:
            timer.cancel()
            if p.poll() is None:p.kill();p.wait()
            p.stdout.close();self._check_config()

    def write_marker_immutable(self,remote,text):
        if remote!=self.destination+'/'+offsite.COMPLETE or type(text) is not bytes or not 1<=len(text)<=receipt.MAX_RECEIPT_BYTES:
            raise offsite.OffsiteError('unexpected offsite completion marker')
        # Marker contains only ciphertext digests. A private anonymous file
        # enables the same immutable FD-bound transfer implementation.
        with tempfile.TemporaryFile() as f:
            f.write(text);f.flush();f.seek(0);self.copy_immutable(f,remote)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('directory','identity','backup-id','remote','config'):p.add_argument('--'+arg,required=True)
    p.add_argument('--rclone',default='rclone');p.add_argument('--age-binary',default='age');p.add_argument('--historical',action='store_true')
    args=p.parse_args(argv)
    try:
        transfer=RcloneTransfer(args.remote,args.config,args.backup_id,binary=args.rclone)
        result=offsite.publish_verified_bundle(args.directory,args.identity,args.backup_id,args.remote,transfer,
                                             age_binary=args.age_binary,allow_historical=args.historical)
        print(f'SIEM immutable offsite bundle verified: {result.files} artifacts; COMPLETE readback verified')
        return 0
    except (ValueError,OSError,subprocess.SubprocessError):
        print('SIEM offsite publication refused or incomplete; no completion implied.',file=sys.stderr)
        return 1

if __name__=='__main__':raise SystemExit(main())
