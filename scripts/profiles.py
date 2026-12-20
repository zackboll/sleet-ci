"""Reviewed qualification requirements. Profile selection is independent of results."""

from dataclasses import dataclass, replace
from types import MappingProxyType

HISTORICAL = "frozen-2026.10.02-r1"
CURRENT = "sleet-2026.11.01-r1"
STACKED = "sleet-2026.11.01-runtime-stacked-r1"
ARCHES = ("amd64", "arm64")
PATH_ENV = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
HARNESS_REPO = "registry.gitlab.com/open-arsenal/ams-gra/hello-world-sk/test/la-cal-harness"


@dataclass(frozen=True)
class Source:
    commit: str
    tree: str
    lock_sha256: str

    def record(self):
        return vars(self).copy()


@dataclass(frozen=True)
class BaseImage:
    tag: str
    index: str
    children: tuple[str, str]

    def ref(self, arch):
        return f"{self.tag}@sha256:{self.children[ARCHES.index(arch)]}"


@dataclass(frozen=True)
class Profile:
    id: str
    source: Source
    parent: Source
    recipe_sha256: str
    rust: str
    cargo_tools: tuple[str, str, str]
    harness_tag: str
    harness_index: str
    harness_children: tuple[str, str]
    cert_count: int
    cert_inventory: str
    variant_inventory: str
    outcomes: tuple[int, int]
    runtime_env: tuple[str, ...]
    health_test: tuple[str, ...]
    health_interval: int
    health_start: int
    glibc_before: str
    glibc_after: str
    bases: tuple[BaseImage, ...] = ()
    rpm_script_sha256: str | None = None
    nonpublishing_hosted: bool = False
    history_inventory: str | None = None

    @property
    def maintained_runtime(self):
        return self.rpm_script_sha256 is not None

    def harness(self):
        return {"repository": HARNESS_REPO, "tag": self.harness_tag, "index": f"sha256:{self.harness_index}",
                "platforms": {arch: f"sha256:{child}" for arch, child in zip(ARCHES, self.harness_children, strict=True)}}

    def recipe(self):
        row = {"parent": self.parent.commit, "containerfile_sha256": self.recipe_sha256}
        if self.rpm_script_sha256:
            row["rpm_script_sha256"] = self.rpm_script_sha256
        return row


INVENTORIES = dict(cert_count=72,
                   cert_inventory="478ec1e73063d7091d01c91ee23fabacdc8306258059d559a1b3d2daac7894b8",
                   variant_inventory="6b905b698a042193a028916f271a973ba88834f5d02ca9f543292770f382e215",
                   outcomes=(260, 8535))
OLD_LOCK = "be57e8d7934fced9cc04ebc9c34c0bdd525e18b597d44d9b012ce8d789e08437"
NEW_LOCK = "08a0646067e01f5f96ba2cb20fe3cf89887e66586f44f8fc27f6c43e6ada4472"
_PROFILES = {
    HISTORICAL: Profile(
        HISTORICAL, Source("bb69f424c466a1f4fb2280e1bd8d6970d7ff2436", "937cfb3615fa6b8ecc25903c2cf32ccf43f3d684", OLD_LOCK),
        Source("53393423af7078000b07176a24bf4b838fbe8e48", "20fc993bd5860c53c5cc1edd2063c6a3ac2bdd60", OLD_LOCK),
        "aead8134f3694af098ca6ce3c8f705cdd1fe754444bb344c95a8e3cb111c7e78", "1.95.0", ("0.22.1", "0.19.4", "0.9.0"),
        "v2026.10.02", "f5e68781867bf8595441350e4a617010a30d3cdf5ad421ba1a0d3f30dec4b53c",
        ("28e55c1b7ed034b216888b15c0e5b74498378c0fb5715162149a73ba9998b117",
         "aa4dc9c716688bc2104d6772de9ca6c8add9341ea7925335ea3c9d1611e47e00"),
        runtime_env=(PATH_ENV, "SLEET_METRICS_PORT=21312"), health_test=("CMD-SHELL", "sleet --health-check || exit 1"),
        health_interval=10, health_start=0, glibc_before="0:2.39-147.el10_3.alma.1", glibc_after="0:2.39-147.el10_3.2.alma.1",
        **INVENTORIES,
    ),
    CURRENT: Profile(
        CURRENT, Source("276d768a9ca0cbe6e897f8ba038f73e80c1c9281", "ccc3b335e4dc63986c10c7167986accef511c217", NEW_LOCK),
        Source("e4ccd9decb056d93c27fbaa8f466b9bffb199d3f", "83ad802af4365cff3c0231658877e74c011969fc", NEW_LOCK),
        "38f782f422ef11c4988f7fd155c7f4690936fd5b6ec79e6e2928bd9743437b18", "1.98.1", ("0.23.0", "0.20.2", "0.9.3"),
        "v2026.11.01", "4d4dea691c6c85c16b128181facbfa71be831e80d2c0152a7e31042313d3f7d1",
        ("fd5d0b1ce85926c2475330ef27b7c51b369cc6e70d02ab58b4dae8bcebe78e83",
         "d5d91a012385153c1687401da66f5ec07a6c38c67bc01f14fbabfd4c1d7a6bfa"),
        runtime_env=(PATH_ENV, "SLEET_METRICS_PORT=21312", "SLEET_BIND_ADDRESS=0.0.0.0", "SLEET_METRICS_ADDRESS=0.0.0.0"),
        health_test=("CMD", "/usr/local/bin/sleet", "--health-check"), health_interval=5, health_start=10,
        glibc_before="0:2.39-147.el10_3.alma.1", glibc_after="0:2.39-147.el10_3.3.alma.1",
        bases=(
            BaseImage("quay.io/almalinuxorg/almalinux:10.2-20261114", "b98e425405322fb266d3ccd6bbd811ed6dd1e251598de8ee07efd1bd3e7b8943",
                      ("5bfee30639952d1314d307c469233a8d1d3c9754b6858b3a576ff184204dfcd4", "2daf886ca91dfd079287ae1d433c39e9206adb7f719a26ca81d8d184c7cbad23")),
            BaseImage("quay.io/almalinuxorg/10-micro:10.3-20261116", "d14c8e94d217d8111718278a21208bea1371f6409a9ca3eecf9a065fb2c62483",
                      ("f1db2788d7b03385814f61abadc7692e59bb773791c6c0fca6dd5afbb3ff8ea8", "21acdc008017e51df813e5eb0e4005bd02460d63273e055cbd889afdc5172eb1")),
            BaseImage("quay.io/almalinuxorg/almalinux:10.3-20261116", "498b0b31dab82c3be22ac50efb8bf865adce85576495da20de8cedc48b29eec6",
                      ("f1846ccee6d9fc8d4a544ac29e5c4a3d8d0c00a8d5c1b6ea23ebe2e6898aa578", "b010919b54b90d0de6809a2455c545e4d5bb39a89707d225229a1b382d3ae3d1")),
        ),
        rpm_script_sha256="de8b124373bb0e505b3d762d0c609619ef3e24d5b1d36a7519c9c38489c739e0",
        **INVENTORIES,
    ),
}
PROFILES = MappingProxyType({**_PROFILES, STACKED: replace(
    _PROFILES[CURRENT], id=STACKED, nonpublishing_hosted=True,
    history_inventory="stacked-source-history.json",
    source=Source("033732d98017e93bd29fbb0bb57883ae1f589147", "8c20166de7f57cc349f303b42236a1993fd19554", NEW_LOCK),
    parent=Source("1922565ad89794fa7e92e3593a73ee8b5350b31e", "24a22c24725c2d902c02520974f8ae213d990f57", NEW_LOCK),
)})


def profile_by_id(name):
    if not isinstance(name, str) or name not in PROFILES:
        raise ValueError("unknown qualification profile")
    return PROFILES[name]


def profile_for_controller(controller):
    profile = profile_by_id(controller.get("profile", HISTORICAL))
    if controller.get("source") != profile.source.record() or controller.get("requested_ref") != profile.source.commit:
        raise ValueError("source identity is not supported by qualification profile")
    return profile