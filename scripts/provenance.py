"""Resolve and verify public Git objects without credentials or mutable checkouts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlencode
from urllib.request import Request, urlopen

GITHUB = "https://github.com/zackboll/sleet.git"
GITLAB = "https://gitlab.com/zackboll/sleet.git"
COMPANION = "https://github.com/zackboll/sleet-ci"
INITIAL = {
    "commit": "53393423af7078000b07176a24bf4b838fbe8e48",
    "tree": "20fc993bd5860c53c5cc1edd2063c6a3ac2bdd60",
    "lock_sha256": "be57e8d7934fced9cc04ebc9c34c0bdd525e18b597d44d9b012ce8d789e08437",
}
MAINTENANCE = {
    "commit": "bb69f424c466a1f4fb2280e1bd8d6970d7ff2436",
    "tree": "937cfb3615fa6b8ecc25903c2cf32ccf43f3d684",
    "lock_sha256": INITIAL["lock_sha256"],
}
MAINTENANCE_RECIPE = {
    "parent": INITIAL["commit"],
    "containerfile_sha256": "aead8134f3694af098ca6ce3c8f705cdd1fe754444bb344c95a8e3cb111c7e78",
}
SCHEMA_REPO = "https://gitlab.com/open-arsenal/uci/standard.git"
SCHEMA_REF = "73a286fc4b881d9f328dbd64148525606a92c33a"
SCHEMA_VERSION = "002.5.0"
SCHEMA_DIR = "03_OAC-STD-002_RevE_UCI_Schema_v2_5"
SCHEMA_FILES = {
    "UCI_MessageDefinitions_v2_5_0.xsd": "ac9430499e1107371345e04430895c8c9f18578c1a6b022958ca43ae8aa7bf27",
    "UCI_SecurityMarkings_v2_5_0.xsd": "4a8056f1503234d423a0c2495844ab65387febced62bea58b87d4f343e9e7a0b",
}
HARNESS_REPO = "registry.gitlab.com/open-arsenal/ams-gra/hello-world-sk/test/la-cal-harness"
HARNESS_TAG = "v2026.10.02"
HARNESS_INDEX = "sha256:f5e68781867bf8595441350e4a617010a30d3cdf5ad421ba1a0d3f30dec4b53c"
HARNESS_PLATFORMS = {
    "amd64": "sha256:28e55c1b7ed034b216888b15c0e5b74498378c0fb5715162149a73ba9998b117",
    "arm64": "sha256:aa4dc9c716688bc2104d6772de9ca6c8add9341ea7925335ea3c9d1611e47e00",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(value, digits=40):
    require(isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{digits}}}", value),
            f"expected a full {digits}-character lowercase hexadecimal identity")
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text())


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", str(path), *args], timeout=180,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )


def fetch(path, url, commit):
    sha(commit)
    git(path, "init", "--quiet")
    git(path, "fetch", "--no-tags", "--depth=1", url, commit)
    require(git(path, "rev-parse", "FETCH_HEAD^{commit}").decode().strip() == commit,
            f"{url}: fetched object is not the requested commit")
    return path


def identity(path, ref="HEAD"):
    commit = sha(git(path, "rev-parse", f"{ref}^{{commit}}").decode().strip())
    return {
        "commit": commit,
        "tree": sha(git(path, "rev-parse", f"{ref}^{{tree}}").decode().strip()),
        "lock_sha256": digest(git(path, "show", f"{ref}:Cargo.lock")),
    }


def clean_checkout(path, expected):
    require(identity(path) == expected, "checkout source commit, tree or lockfile object mismatch")
    require(git(path, "rev-parse", "--abbrev-ref", "HEAD").strip() == b"HEAD", "HEAD is not detached")
    require(not git(path, "status", "--porcelain=v1", "--untracked-files=no"), "tracked source changed")
    require(digest((Path(path) / "Cargo.lock").read_bytes()) == expected["lock_sha256"], "working lockfile changed")


def publication_source(ctl):
    require(ctl["source"] == MAINTENANCE and ctl["requested_ref"] == MAINTENANCE["commit"]
            and ctl["remote_sources"] == {GITHUB: MAINTENANCE, GITLAB: MAINTENANCE}
            and ctl["runtime_recipe"] == MAINTENANCE_RECIPE,
            "only the reviewed maintenance source may transfer images")


def campaign_context():
    require(os.environ["GITHUB_REPOSITORY"] == "zackboll/sleet-ci", "incorrect companion repository")
    return {
        "companion_repository": COMPANION,
        "ci_commit": sha(os.environ["GITHUB_SHA"]),
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
    }


def verify_harness_index():
    registry_path = HARNESS_REPO.split("/", 1)[1]
    query = urlencode({"service": "container_registry", "scope": f"repository:{registry_path}:pull"})
    with urlopen(f"https://gitlab.com/jwt/auth?{query}", timeout=45) as response:
        token = json.load(response)["token"]
    request = Request(f"https://registry.gitlab.com/v2/{registry_path}/manifests/{HARNESS_TAG}", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.oci.image.index.v1+json",
    })
    with urlopen(request, timeout=45) as response:
        data = response.read()
    require("sha256:" + digest(data) == HARNESS_INDEX, "harness tag does not resolve to reviewed index")
    platforms = {m["platform"]["architecture"]: m["digest"] for m in json.loads(data)["manifests"]
                 if m["platform"]["os"] == "linux"}
    require(platforms == HARNESS_PLATFORMS, "harness platform index differs from reviewed pins")


def resolve(commit):
    sha(commit)
    found = {}
    recipes = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, url in (("github", GITHUB), ("gitlab", GITLAB)):
            path = Path(tmp, name)
            path.mkdir()
            found[url] = identity(fetch(path, url, commit), "FETCH_HEAD")
            if commit == MAINTENANCE["commit"]:
                headers = git(path, "cat-file", "commit", commit).split(b"\n\n", 1)[0].splitlines()
                parents = [line.removeprefix(b"parent ").decode() for line in headers if line.startswith(b"parent ")]
                require(parents == [MAINTENANCE_RECIPE["parent"]], "incorrect maintenance parent")
                recipes[url] = {"parent": parents[0], "containerfile_sha256":
                                digest(git(path, "show", f"{commit}:Containerfile"))}
        require(found[GITHUB] == found[GITLAB], "GitHub/GitLab source identity mismatch")
        if commit == INITIAL["commit"]:
            require(found[GITHUB] == INITIAL, "initial qualification identity mismatch")
        if commit == MAINTENANCE["commit"]:
            require(found[GITHUB] == MAINTENANCE and all(r == MAINTENANCE_RECIPE for r in recipes.values()),
                    "maintenance source identity mismatch")
        path = Path(tmp, "schema")
        path.mkdir()
        fetch(path, SCHEMA_REPO, SCHEMA_REF)
        actual = {name: digest(git(path, "show", f"FETCH_HEAD:{SCHEMA_DIR}/{name}")) for name in SCHEMA_FILES}
        require(actual == SCHEMA_FILES, "pinned upstream schema contents not as expected")
        schema_tree = git(path, "rev-parse", "FETCH_HEAD^{tree}").decode().strip()
    verify_harness_index()
    return {
        **campaign_context(), "source_repository": GITHUB, "authoritative_repository": GITLAB,
        "requested_ref": commit, "source": found[GITHUB], "remote_sources": found,
        **({"runtime_recipe": recipes[GITHUB]} if recipes else {}),
        "schema": {"repository": SCHEMA_REPO, "commit": SCHEMA_REF, "tree": sha(schema_tree),
                   "version": SCHEMA_VERSION, "files": actual},
        "harness": {"repository": HARNESS_REPO, "tag": HARNESS_TAG, "index": HARNESS_INDEX,
                    "platforms": HARNESS_PLATFORMS},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("resolve").add_argument("output", type=Path)
    check = sub.add_parser("check")
    check.add_argument("controller", type=Path)
    check.add_argument("checkout", type=Path)
    args = parser.parse_args()
    if args.cmd == "check":
        clean_checkout(args.checkout, read_json(args.controller)["source"])
    else:
        commit = sha(os.environ["REQUESTED_SHA"])
        require(commit == MAINTENANCE["commit"], "full qualification requires the reviewed maintenance commit")
        controller = resolve(commit)
        publication_source(controller)
        write_json(args.output, controller)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print(f"commit={controller['source']['commit']}", file=output)
        print(json.dumps(controller, indent=2))


if __name__ == "__main__":
    main()