The GSlicer browser bundle goes here. It is not committed.

Build it in the gslicer repository with `./scripts/build-web.sh`, then run
`./scripts/sync-web.sh` from this repository to copy `target/web` here.
The Dockerfile copies this directory into the image as `/srv/web`.
