# Experimental x86_64 Patroni dependency lock

This alternate Dockerfile does not change the existing HA laboratory
Dockerfile or production deployment. It fixes the base digest, all additional
Alpine package versions observed in the accepted old laboratory image, and
the CPython 3.14 musllinux x86_64 wheel hashes from official PyPI release file
metadata. The lab used ydiff 1.4.2, whose release only publishes an sdist;
Patroni 4.1.6 requires ydiff <1.5 (the first build correctly failed pip check).
Use the pinned 1.4.2 sdist and a separately hash-pinned setuptools wheel,
without build isolation or dependency resolution; remove setuptools after
building ydiff. A new complete image test including all four domains is required. Alpine packages are
signature checked by apk; fully archival reproducibility also requires
preserving verified packages and repository index availability, which this
draft does not provide.

No unverified files were installed by preparing this lock. The initial local
download did not complete; the actual build must verify the hashes using pip
and succeed with all resolved dependencies, with the exact base digest and
all package versions. The build intentionally fails rather than falling back
to any other source distributions or unpinned versions. Use only a newly named test
image; inspect installed distributions, check Patroni and PostgreSQL versions,
validate non-root operation and reproduce the four-domain K3s acceptance on
the actual image before claiming readiness. The current lab image stays in
place.
