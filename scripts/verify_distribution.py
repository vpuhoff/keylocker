"""Check built package metadata before artifacts reach the publishing job."""

import argparse
import os
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath


def verify_distributions(directory: str | Path, release_tag: str | None = None) -> str:
    directory = Path(directory)
    wheels = list(directory.glob("*.whl"))
    sources = list(directory.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sources) != 1:
        raise ValueError("Expected exactly one wheel and one source distribution")

    with zipfile.ZipFile(wheels[0]) as wheel:
        metadata = [
            name for name in wheel.namelist() if name.endswith(".dist-info/METADATA")
        ]
        if len(metadata) != 1:
            raise ValueError("Expected exactly one wheel METADATA")
        wheel_headers = BytesParser().parsebytes(wheel.read(metadata[0]))
        if "keylocker/py.typed" not in wheel.namelist():
            raise ValueError("Wheel is missing keylocker/py.typed")

    with tarfile.open(sources[0], "r:gz") as source:
        source_metadata = [
            member for member in source.getmembers()
            if member.isfile()
            and len(PurePosixPath(member.name).parts) == 2
            and PurePosixPath(member.name).name == "PKG-INFO"
        ]
        if len(source_metadata) != 1:
            raise ValueError("Expected exactly one top-level sdist PKG-INFO")
        if not any(name.endswith("/keylocker/py.typed") for name in source.getnames()):
            raise ValueError("Source distribution is missing keylocker/py.typed")
        stream = source.extractfile(source_metadata[0])
        if stream is None:
            raise ValueError("Could not read sdist PKG-INFO")
        with stream:
            source_headers = BytesParser().parse(stream)

    version = wheel_headers.get("Version")
    if not version or source_headers.get("Version") != version:
        raise ValueError("Wheel and sdist versions must match and be nonempty")
    if wheel_headers.get("Name") != "keylocker" or source_headers.get("Name") != "keylocker":
        raise ValueError("Both distributions must belong to keylocker")
    if release_tag and (
        not release_tag.startswith("v") or version != release_tag[1:]
    ):
        raise ValueError(f"Built version {version!r} does not match tag {release_tag!r}")
    return version


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    version = verify_distributions(args.directory, os.environ.get("RELEASE_TAG"))
    print(f"Verified keylocker wheel and sdist: {version}")
