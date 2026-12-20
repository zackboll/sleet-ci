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

from profiles import CURRENT, HISTORICAL, HARNESS_REPO, PROFILES, STACKED, profile_for_controller

GITHUB = "https://github.com/zackboll/sleet.git"
GITLAB = "https://gitlab.com/zackboll/sleet.git"
CANONICAL = "https://gitlab.com/open-arsenal/ams-gra/hello-world-sk/infra/sleet.git"
COMPANION = "https://github.com/zackboll/sleet-ci"
INITIAL = PROFILES[HISTORICAL].parent.record()
MAINTENANCE = PROFILES[HISTORICAL].source.record()
MAINTENANCE_RECIPE = PROFILES[HISTORICAL].recipe()
SCHEMA_REPO = "https://gitlab.com/open-arsenal/uci/standard.git"
SCHEMA_REF = "73a286fc4b881d9f328dbd64148525606a92c33a"
SCHEMA_VERSION = "002.5.0"
SCHEMA_DIR = "03_OAC-STD-002_RevE_UCI_Schema_v2_5"
SCHEMA_FILES = {
    "UCI_MessageDefinitions_v2_5_0.xsd": "ac9430499e1107371345e04430895c8c9f18578c1a6b022958ca43ae8aa7bf27",
    "UCI_SecurityMarkings_v2_5_0.xsd": "4a8056f1503234d423a0c2495844ab65387febced62bea58b87d4f343e9e7a0b",
}
SCHEMA_TREE = "c24a2fcd6009e0cceb783b92b9552bc5b0463f51"
_FROZEN_HARNESS = PROFILES[HISTORICAL].harness()
HARNESS_TAG, HARNESS_INDEX, HARNESS_PLATFORMS = (_FROZEN_HARNESS[k] for k in ("tag", "index", "platforms"))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(value, digits=40):
    require(isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{digits}}}", value),
            f"expected a full {digits}-character lowercase hexadecimal identity")
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path, *, reject_duplicates=False):
    def unique_fields(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), f"duplicate JSON fields in {Path(path).name}")
        return fields

    return json.loads(Path(path).read_text(), object_pairs_hook=unique_fields if reject_duplicates else None)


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
    require(ctl.get("profile", HISTORICAL) == HISTORICAL and "scope" not in ctl
            and ctl["source"] == MAINTENANCE and ctl["requested_ref"] == MAINTENANCE["commit"]
            and ctl["remote_sources"] == {GITHUB: MAINTENANCE, GITLAB: MAINTENANCE}
            and ctl["runtime_recipe"] == MAINTENANCE_RECIPE,
            "only the reviewed maintenance source may transfer images")


def local_controller():
    return maintenance_controller(PROFILES[CURRENT], "local")


def maintenance_controller(profile, scope):
    return {"profile": profile.id, "scope": scope, "requested_ref": profile.source.commit,
            "source": profile.source.record(), "runtime_recipe": profile.recipe(), "harness": profile.harness(),
            "baseline": {"repository": CANONICAL, **profile.parent.record()},
            "schema": {"repository": SCHEMA_REPO, "commit": SCHEMA_REF, "tree": SCHEMA_TREE,
                       "version": SCHEMA_VERSION, "files": SCHEMA_FILES.copy()}}


def hosted_controller(campaign):
    require(set(campaign) == {"companion_repository", "ci_commit", "ci_tree", "run_id", "attempt"}
            and campaign["companion_repository"] == COMPANION, "wrong hosted companion context")
    sha(campaign["ci_commit"])
    sha(campaign["ci_tree"])
    require(all(type(campaign[k]) is int and campaign[k] > 0 for k in ("run_id", "attempt")),
            "invalid hosted attempt")
    profile = PROFILES[STACKED]
    return maintenance_controller(profile, "hosted-nonpublishing") | {
        "campaign": campaign, "remote_sources": {GITHUB: profile.source.record(), GITLAB: profile.source.record()},
    }


def qualification_profile(ctl):
    profile = profile_for_controller(ctl)
    if profile.id == CURRENT:
        require(ctl == local_controller(), "local controller differs from reviewed profile identities")
    elif profile.id == STACKED:
        require(ctl == hosted_controller(ctl["campaign"]), "wrong non-publishing hosted controller")
    else:
        publication_source(ctl)
        # Frozen and pre-profile controller bytes are not rewritten.
        require(all(ctl["harness"].get(k) == profile.harness()[k] for k in ("index", "platforms"))
                and all(ctl["harness"].get(k, v) == v for k, v in profile.harness().items()), "wrong harness identity")
    return profile


def check_qualification_checkout(path, ctl):
    profile = qualification_profile(ctl)
    clean_checkout(path, profile.source.record())
    if profile.maintained_runtime:
        require(not git(path, "status", "--porcelain=v1", "--untracked-files=normal"), "unexpected local source files")
        require(git(path, "rev-list", "--parents", "-n1", "HEAD").decode().split() ==
                [profile.source.commit, profile.parent.commit] and identity(path, "HEAD^") == profile.parent.record(),
                "wrong maintenance baseline")
        for name, expected in (("Containerfile", profile.recipe_sha256),
                               ("scripts/update-runtime-rpms.sh", profile.rpm_script_sha256)):
            require(digest((path / name).read_bytes()) == expected, f"wrong reviewed recipe: {name}")
    return profile


def campaign_context():
    require(os.environ["GITHUB_REPOSITORY"] == "zackboll/sleet-ci", "incorrect companion repository")
    return {
        "companion_repository": COMPANION,
        "ci_commit": sha(os.environ["GITHUB_SHA"]),
        "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
    }


def verify_harness_index(profile=PROFILES[HISTORICAL]):
    harness = profile.harness()
    registry_path = HARNESS_REPO.split("/", 1)[1]
    query = urlencode({"service": "container_registry", "scope": f"repository:{registry_path}:pull"})
    with urlopen(f"https://gitlab.com/jwt/auth?{query}", timeout=45) as response:
        token = json.load(response)["token"]
    request = Request(f"https://registry.gitlab.com/v2/{registry_path}/manifests/{profile.harness_tag}", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.oci.image.index.v1+json",
    })
    with urlopen(request, timeout=45) as response:
        data = response.read()
    require("sha256:" + digest(data) == harness["index"], "harness tag does not resolve to reviewed index")
    platforms = [(m["platform"]["architecture"], m["digest"]) for m in json.loads(data)["manifests"]
                 if m["platform"]["os"] == "linux"]
    require(sorted(platforms) == sorted(harness["platforms"].items()), "harness platform index differs from reviewed pins")


def resolve(commit):
    sha(commit)
    require(commit in {INITIAL["commit"], MAINTENANCE["commit"]}, "unsupported hosted source revision")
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
    local = sub.add_parser("local-controller")
    local.add_argument("checkout", type=Path)
    local.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.cmd == "check":
        check_qualification_checkout(args.checkout, read_json(args.controller))
    elif args.cmd == "local-controller":
        controller = local_controller()
        check_qualification_checkout(args.checkout, controller)
        write_json(args.output, controller)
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