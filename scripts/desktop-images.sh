# Sourced, not run: the names of the desktop app's build images, for every
# script that uses one (build-desktop.sh builds them; build-desktop-deb.sh and
# crates/sparepact-desktop/lab/guards_off.py run in them). Needs $repo.
# Tagged with a hash of the Containerfiles, so a change to one (a new base
# image) is built rather than the old image used again.
tag="$(cat "$repo"/packaging/desktop/Containerfile.linux "$repo"/packaging/desktop/Containerfile.windows | sha256sum | cut -c1-12)"
linux_image="localhost/sparepact-desktop-build:deb12-$tag"
windows_image="localhost/sparepact-desktop-build:win-$tag"
