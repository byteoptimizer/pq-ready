"""Version awareness.

Whether a service offers hybrid key exchange often depends on a version and
not on code: the `go` line in go.mod, the OpenSSL in a base image, the Node or
JDK release, the rustls version in Cargo.lock. Every threshold below comes
from a primary source listed in references/sources.md.

A version is reported as a finding only when it rules hybrid key exchange
out. When a version cannot be pinned down (a floating image tag, a range) the
scanner says so in the "could not check" list instead of guessing.
"""

import json
import re
from typing import Dict, List, Optional, Tuple

from .model import Fact, FileResult, Unchecked, define, hit

RT_REF = "references/runtimes.md"
SRV_REF = "references/tls-servers.md"

# --------------------------------------------------------------- thresholds
GO_MIN_MINOR = 24  # Go 1.24: X25519MLKEM768 on by default (go.dev/doc/go1.24)
NODE_FIRST_PQ = {22: (22, 20, 0), 24: (24, 5, 0), 25: (25, 0, 0), 26: (26, 0, 0)}  # first release bundling OpenSSL 3.5
NODE_NEVER = set(range(0, 22)) | {23}  # these lines never bundled OpenSSL 3.5 (nodejs.org/dist/index.json)
JDK_PQ_TLS = 27  # JEP 527, delivered in JDK 27
CADDY_PQ = (2, 10)  # Caddy v2.10.0 release notes
ENVOY_PQ = (1, 40)  # Envoy 1.40.0 release notes
RUSTLS_PQ_LOW = (0, 23, 22)  # supported, low priority
RUSTLS_PQ = (0, 23, 27)  # offered first with default features

OS_OPENSSL: Dict[Tuple[str, str], str] = {
    ("debian", "11"): "1.1", ("debian", "12"): "3.0", ("debian", "13"): "3.5",
    ("ubuntu", "20.04"): "1.1", ("ubuntu", "22.04"): "3.0", ("ubuntu", "24.04"): "3.0",
    ("ubuntu", "25.10"): "3.5", ("ubuntu", "26.04"): "3.5", ("ubuntu", "26.10"): "4.0",
    ("alpine", "3.19"): "3.1", ("alpine", "3.20"): "3.3", ("alpine", "3.21"): "3.3",
    ("alpine", "3.22"): "3.5", ("alpine", "3.23"): "3.5",
}
DEBIAN_CODENAMES = {"bullseye": "11", "bookworm": "12", "trixie": "13"}
UBUNTU_CODENAMES = {"focal": "20.04", "jammy": "22.04", "noble": "24.04", "questing": "25.10"}

TLS_TERMINATORS = {"nginx", "httpd", "haproxy", "openresty/openresty", "nginxinc/nginx-unprivileged"}
JDK_IMAGES = ("eclipse-temurin", "openjdk", "amazoncorretto", "azul/zulu-openjdk", "ibm-semeru-runtimes",
              "sapmachine", "mcr.microsoft.com/openjdk/jdk")

define("go.version-old", "high", "runtime", "Go version keeps hybrid key exchange off",
       "crypto/tls offers X25519MLKEM768 by default only from Go 1.24, and the default follows the go line "
       "in the main module's go.mod, even on a newer toolchain.",
       "Raise the go line in go.mod (and the toolchain) to 1.24 or later, then run your tests.", RT_REF)
define("go.godebug-off", "high", "runtime", "GODEBUG turns hybrid key exchange off",
       "tlsmlkem=0 (or an old godebug default) switches X25519MLKEM768 off in crypto/tls.",
       "Remove tlsmlkem=0 or the old godebug default.", RT_REF)
define("docker.openssl-old", "medium", "runtime", "Base image OpenSSL has no ML-KEM",
       "OpenSSL gained ML-KEM in 3.5. Programs in this image that use the system OpenSSL cannot offer "
       "X25519MLKEM768, for inbound or outbound TLS.",
       "Move to a base image with OpenSSL 3.5 or later (for example Debian 13, Ubuntu 26.04 or Alpine 3.22).", RT_REF)
define("node.version-old", "high", "runtime", "Node.js version without hybrid key exchange",
       "Node's TLS uses the OpenSSL bundled with Node. Only releases that bundle OpenSSL 3.5 or later "
       "offer X25519MLKEM768 by default.",
       "Use Node 22.20.0, 24.5.0, 25.0.0, 26.0.0 or later on those lines.", RT_REF)
define("jdk.version-old", "medium", "runtime", "JDK release before hybrid TLS",
       "The JDK's TLS (JSSE) enables X25519MLKEM768 by default from JDK 27 (JEP 527). This JDK predates "
       "that unless your vendor backported it.",
       "Plan a move to JDK 27 or later, or use a TLS provider that supports X25519MLKEM768.", RT_REF)
define("caddy.version-old", "high", "runtime", "Caddy version before hybrid default",
       "Caddy enables x25519mlkem768 by default from v2.10.0.", "Use Caddy 2.10 or later.", SRV_REF)
define("envoy.version-old", "high", "runtime", "Envoy version before hybrid default",
       "Envoy added X25519MLKEM768 to its default ECDH curves in 1.40.0.",
       "Use Envoy 1.40 or later, or set ecdh_curves explicitly.", SRV_REF)
define("rust.rustls-old", "high", "runtime", "rustls version without preferred hybrid key exchange",
       "rustls with aws-lc-rs supports X25519MLKEM768 from 0.23.22 and offers it first by default from 0.23.27.",
       "Update rustls to 0.23.27 or later with the aws-lc-rs provider.", RT_REF)
define("rust.rustls-ring-only", "high", "runtime", "rustls built with ring only",
       "The lockfile has rustls and ring but not aws-lc-rs. The ring provider has no ML-KEM.",
       "Enable the aws-lc-rs provider (the rustls default).", RT_REF)
define("cfg.godebug-env", "high", "runtime", "GODEBUG turns hybrid key exchange off",
       "tlsmlkem=0 in the environment switches X25519MLKEM768 off in Go programs.",
       "Remove tlsmlkem=0.", RT_REF)
define("cfg.node-tls-max", "high", "tls-config", "Node TLS capped below 1.3",
       "--tls-max-v1.2 (or lower) caps Node at TLS 1.2, which has no hybrid key exchange.",
       "Remove the flag.", RT_REF)
define("cfg.jdk-groups", "high", "tls-config", "JDK named groups pinned",
       "jdk.tls.namedGroups replaces the JDK default group list, and this list has no ML-KEM hybrid.",
       "Remove the property or list X25519MLKEM768 first (JDK 27 or later).", RT_REF)
define("cfg.jdk-protocols", "high", "tls-config", "JDK TLS protocols capped below 1.3",
       "This system property enables only the listed protocols and TLS 1.3 is not among them.",
       "Add TLSv1.3 or remove the property.", RT_REF)
define("cfg.traefik-curves", "high", "tls-config", "Traefik curvePreferences pinned",
       "Setting curvePreferences replaces Traefik's Go defaults, which include X25519MLKEM768.",
       "Remove curvePreferences or include X25519MLKEM768 (Traefik 3.7.21 or later accepts it).", SRV_REF)
define("cfg.envoy-curves", "high", "tls-config", "Envoy ecdh_curves pinned",
       "ecdh_curves is set without X25519MLKEM768.", "Remove the override or include X25519MLKEM768.", SRV_REF)
define("cfg.tls-max-12", "high", "tls-config", "TLS capped below 1.3",
       "The maximum TLS version is set below 1.3, so hybrid key exchange is impossible.",
       "Allow TLS 1.3.", SRV_REF)
define("cfg.ingress-nginx", "high", "tls-config", "ingress-nginx TLS setting blocks hybrid key exchange",
       "The ingress-nginx ConfigMap disables TLS 1.3 or pins classical groups.",
       "Allow TLSv1.3 and leave ssl-ecdh-curve unset or include X25519MLKEM768.", SRV_REF)
define("cloud.aws-elb-policy", "high", "tls-config", "AWS load balancer TLS policy without post-quantum",
       "AWS ELB policies with post-quantum key exchange carry -PQ- in their name. This policy has none, "
       "so the load balancer negotiates classical key exchange with every client.",
       "Use a PQ policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 after checking client support.", SRV_REF)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _vtuple(s: str) -> Optional[Tuple[int, ...]]:
    m = re.match(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", s.strip())
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


# --------------------------------------------------------------- go.mod / go.work
def check_gomod(path: str, text: str, res: FileResult) -> None:
    m = re.search(r"(?m)^go[ \t]+(\d+)\.(\d+)(?:\.(\d+))?\s*$", text)
    if m:
        minor = int(m.group(2))
        ver = "%s.%s" % (m.group(1), m.group(2)) + ("." + m.group(3) if m.group(3) else "")
        line = _line(text, m.start())
        ok = int(m.group(1)) > 1 or minor >= GO_MIN_MINOR
        res.facts.append(Fact("runtime", "Go (go.mod go line)", ver, path, line, "yes" if ok else "no",
                              "decides crypto/tls defaults for programs built from this module"))
        if not ok:
            res.findings.append(hit("go.version-old", path, line, algorithm="TLS", detail="go " + ver))
    t = re.search(r"(?m)^toolchain[ \t]+go(\d+\.\d+(?:\.\d+)?)", text)
    if t:
        res.facts.append(Fact("runtime", "Go toolchain", t.group(1), path, _line(text, t.start())))
    for g in re.finditer(r"(?m)^godebug[ \t]+(?:\(([^)]*)\)|(.+)$)", text):
        body = g.group(1) or g.group(2) or ""
        if _godebug_off(body):
            res.findings.append(hit("go.godebug-off", path, _line(text, g.start()), detail=" ".join(body.split())))


def _godebug_off(s: str) -> bool:
    if re.search(r"\btlsmlkem\s*=\s*0\b", s):
        return True
    d = re.search(r"\bdefault\s*=\s*go1\.(\d+)", s)
    return bool(d and int(d.group(1)) < GO_MIN_MINOR)


def check_go_directives(path: str, raw: str, res: FileResult) -> None:
    for m in re.finditer(r"(?m)^//go:debug[ \t]+(.+)$", raw):
        if _godebug_off(m.group(1)):
            res.findings.append(hit("go.godebug-off", path, _line(raw, m.start()), detail=m.group(1).strip()))


# --------------------------------------------------------------- Node version helpers
def node_status(v: Tuple[int, ...]) -> str:
    major = v[0]
    if major in NODE_FIRST_PQ:
        if len(v) < 2:
            # Every release on a line whose first PQ release is X.0.0 has it.
            return "yes" if NODE_FIRST_PQ[major][1:] == (0, 0) else "floating"
        full = tuple(list(v) + [0] * (3 - len(v)))
        return "yes" if full >= NODE_FIRST_PQ[major] else "no"
    if major in NODE_NEVER:
        return "no"
    return "unknown"


def _node_version(res: FileResult, path: str, line: int, spec: str, source: str) -> None:
    v = _vtuple(spec)
    if not v:
        res.unchecked.append(Unchecked(path, line, "Node.js version '%s'" % spec.strip(),
                                       "Not a plain version; check `node -p process.versions.openssl` in production (needs 3.5 or later)."))
        return
    st = node_status(v)
    res.facts.append(Fact("runtime", "Node.js (%s)" % source, ".".join(map(str, v)), path, line,
                          {"floating": "unknown"}.get(st, st), "Node bundles its own OpenSSL"))
    if st == "no":
        res.findings.append(hit("node.version-old", path, line, algorithm="TLS", detail="Node " + ".".join(map(str, v))))
    elif st == "floating":
        first = ".".join(map(str, NODE_FIRST_PQ[v[0]]))
        res.unchecked.append(Unchecked(path, line, "Node.js %d (major only)" % v[0],
                                       "Builds of %s or later bundle OpenSSL 3.5; older %d.x builds do not. Pin %s or later." % (first, v[0], first)))
    elif st == "unknown":
        res.unchecked.append(Unchecked(path, line, "Node.js %s" % ".".join(map(str, v)),
                                       "Not in the verified table; check `node -p process.versions.openssl` (needs 3.5 or later)."))


def check_node_version_file(path: str, text: str, res: FileResult) -> None:
    first = text.strip().splitlines()[0].strip() if text.strip() else ""
    if first:
        _node_version(res, path, 1, first, "version file")


def check_tool_versions(path: str, text: str, res: FileResult) -> None:
    for m in re.finditer(r"(?m)^(nodejs|golang|java)[ \t]+(\S+)", text):
        line = _line(text, m.start())
        tool, ver = m.group(1), m.group(2)
        if tool == "nodejs":
            _node_version(res, path, line, ver, ".tool-versions")
        elif tool == "golang":
            res.facts.append(Fact("runtime", "Go toolchain (.tool-versions)", ver, path, line))
        else:
            res.facts.append(Fact("runtime", "JDK (.tool-versions)", ver, path, line))


NODE_CRYPTO_DEPS = ("node-forge", "node-rsa", "jsrsasign", "elliptic", "tweetnacl", "jsonwebtoken", "jose",
                    "@noble/curves", "@noble/post-quantum", "@noble/ciphers", "libsodium-wrappers", "openpgp")


def check_package_json(path: str, text: str, res: FileResult) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    volta = data.get("volta")
    if isinstance(volta, dict) and isinstance(volta.get("node"), str):
        _node_version(res, path, _find_line(text, '"volta"'), volta["node"], "volta")
    engines = data.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        res.facts.append(Fact("runtime", "Node.js (engines range)", engines["node"], path, _find_line(text, '"engines"'),
                              "unknown", "a range; the deployed Node version decides"))
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name in NODE_CRYPTO_DEPS:
            if name in deps and isinstance(deps[name], str):
                res.facts.append(Fact("library", name, deps[name], path, _find_line(text, '"%s"' % name), "n/a"))


def _find_line(text: str, needle: str) -> int:
    i = text.find(needle)
    return _line(text, i) if i >= 0 else 1


# --------------------------------------------------------------- Dockerfile
def _parse_image(ref: str) -> Tuple[str, str]:
    ref = ref.split("@", 1)[0]
    name, tag = ref, "latest"
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
    for prefix in ("docker.io/library/", "docker.io/", "library/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    return name.lower(), tag


def image_os(name: str, tag: str) -> Optional[Tuple[str, str]]:
    """Return (distro, version) when the image name or tag pins it."""
    base = name.rsplit("/", 1)[-1]
    if base == "debian":
        t = tag.split("-")[0]
        if t in DEBIAN_CODENAMES:
            return ("debian", DEBIAN_CODENAMES[t])
        m = re.match(r"^(\d+)", t)
        return ("debian", m.group(1)) if m else None
    if base == "ubuntu":
        t = tag.split("-")[0]
        if t in UBUNTU_CODENAMES:
            return ("ubuntu", UBUNTU_CODENAMES[t])
        m = re.match(r"^(\d+\.\d+)", t)
        return ("ubuntu", m.group(1)) if m else None
    if base == "alpine":
        m = re.match(r"^(\d+\.\d+)", tag)
        return ("alpine", m.group(1)) if m else None
    for part in re.split(r"[-_]", tag):
        if part in DEBIAN_CODENAMES:
            return ("debian", DEBIAN_CODENAMES[part])
        if part in UBUNTU_CODENAMES:
            return ("ubuntu", UBUNTU_CODENAMES[part])
        m = re.match(r"^alpine(\d+\.\d+)$", part)
        if m:
            return ("alpine", m.group(1))
    return None


def _subst_args(s: str, args: Dict[str, str]) -> str:
    def rep(m: "re.Match[str]") -> str:
        key = m.group(1) or m.group(3)
        if key in args:
            return args[key]
        return m.group(2) if m.group(2) is not None else m.group(0)
    return re.sub(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)", rep, s)


def check_dockerfile(path: str, text: str, res: FileResult) -> None:
    # Join line continuations but keep line numbers of the first line.
    logical: List[Tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.split("\n"), 1):
        if not buf:
            start = i
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += raw
        logical.append((start, buf))
        buf = ""
    if buf:
        logical.append((start, buf))

    args: Dict[str, str] = {}
    stages: List[Dict[str, object]] = []
    names: Dict[str, int] = {}
    for line_no, content in logical:
        s = content.strip()
        m = re.match(r"(?i)^ARG\s+(\w+)=(\S+)", s)
        if m:
            args.setdefault(m.group(1), m.group(2).strip("\"'"))
            continue
        m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", s)
        if m:
            ref = _subst_args(m.group(1), args)
            stage = {"ref": ref, "line": line_no, "name": (m.group(2) or "").lower()}
            if ref.lower() in names:
                stage["parent"] = names[ref.lower()]
            stages.append(stage)
            if stage["name"]:
                names[str(stage["name"])] = len(stages) - 1
            continue
        _check_env_text(path, line_no, s, res)

    if not stages:
        return
    for idx, st in enumerate(stages):
        if "parent" in st:
            continue
        name, tag = _parse_image(str(st["ref"]))
        line = int(st["line"])  # type: ignore[arg-type]
        res.facts.append(Fact("image", name, tag, path, line, "n/a"))
        if "$" in tag or "$" in name:
            if idx != len(stages) - 1:  # the final stage is reported by analyze_runtime_image
                res.unchecked.append(Unchecked(path, line, "image %s:%s" % (name, tag), "Built from a build argument without a default."))
            continue
        if name == "golang" or name.endswith("/golang"):
            v = _vtuple(tag)
            if v and len(v) >= 2:
                ok = v[0] > 1 or v[1] >= GO_MIN_MINOR
                res.facts.append(Fact("runtime", "Go toolchain (image)", "%d.%d" % (v[0], v[1]), path, line, "yes" if ok else "no"))
                if not ok:
                    res.findings.append(hit("go.version-old", path, line, algorithm="TLS", detail="%s:%s" % (name, tag),
                                            reason="Binaries built with Go before 1.24 cannot offer X25519MLKEM768."))
            else:
                res.unchecked.append(Unchecked(path, line, "%s:%s" % (name, tag), "Floating Go tag; the toolchain version depends on build time."))

    # The final stage is what runs. Follow stage references to its base image.
    final = len(stages) - 1
    seen = set()
    while "parent" in stages[final] and final not in seen:
        seen.add(final)
        final = int(stages[final]["parent"])  # type: ignore[arg-type]
    line = int(stages[-1]["line"])  # type: ignore[arg-type]
    analyze_runtime_image(path, line, str(stages[final]["ref"]), res)


def analyze_runtime_image(path: str, line: int, ref: str, res: FileResult) -> None:
    """Check the image a container runs: its Node or JDK version, Caddy or
    Envoy version, or the OpenSSL of its OS release."""
    name, tag = _parse_image(ref)
    if name == "scratch":
        return
    if "$" in tag or "$" in name:
        res.unchecked.append(Unchecked(path, line, "image %s" % ref, "The image comes from a variable, so its version is unknown here."))
        return
    base = name.rsplit("/", 1)[-1]
    if name == "node" or base == "node":
        _node_version(res, path, line, tag.split("-")[0], "image")
        return
    if name in JDK_IMAGES or base in ("openjdk", "eclipse-temurin", "amazoncorretto", "zulu-openjdk") or re.match(r"^gcr\.io/distroless/java\d+", name):
        jm = re.search(r"java(\d+)", name) or re.match(r"^(\d+)", tag)
        if jm:
            major = int(jm.group(1))
            res.facts.append(Fact("runtime", "JDK (image)", str(major), path, line, "yes" if major >= JDK_PQ_TLS else "no"))
            if major < JDK_PQ_TLS:
                res.findings.append(hit("jdk.version-old", path, line, algorithm="TLS", detail="%s:%s" % (name, tag)))
        else:
            res.unchecked.append(Unchecked(path, line, "%s:%s" % (name, tag), "Could not read the JDK version from the tag."))
        return
    if base == "caddy":
        v = _vtuple(tag)
        if v and len(v) >= 2:
            ok = v[:2] >= CADDY_PQ
            res.facts.append(Fact("tls-library", "Caddy", "%d.%d" % v[:2], path, line, "yes" if ok else "no"))
            if not ok:
                res.findings.append(hit("caddy.version-old", path, line, algorithm="TLS", detail="%s:%s" % (name, tag)))
        else:
            res.unchecked.append(Unchecked(path, line, "%s:%s" % (name, tag), "Floating Caddy tag; 2.10 or later enables the hybrid by default."))
        return
    if name in ("envoyproxy/envoy", "envoyproxy/envoy-distroless"):
        v = _vtuple(tag.lstrip("v").split("-")[0])
        if v and len(v) >= 2:
            ok = v[:2] >= ENVOY_PQ
            res.facts.append(Fact("tls-library", "Envoy", "%d.%d" % v[:2], path, line, "yes" if ok else "no"))
            if not ok:
                res.findings.append(hit("envoy.version-old", path, line, algorithm="TLS", detail="%s:%s" % (name, tag)))
        else:
            res.unchecked.append(Unchecked(path, line, "%s:%s" % (name, tag), "Could not read the Envoy version from the tag."))
        return
    if name.startswith("gcr.io/distroless/static"):
        return
    osv = image_os(name, tag)
    if not osv:
        res.unchecked.append(Unchecked(path, line, "%s:%s" % (name, tag),
                                       "The tag does not pin the OS release, so the OpenSSL version is unknown. "
                                       "Check with: docker run --rm IMAGE openssl version"))
        return
    ossl = OS_OPENSSL.get(osv)
    if not ossl:
        res.unchecked.append(Unchecked(path, line, "%s:%s (%s %s)" % (name, tag, osv[0], osv[1]),
                                       "This OS release is not in the verified OpenSSL table."))
        return
    capable = tuple(int(x) for x in ossl.split(".")) >= (3, 5)
    res.facts.append(Fact("tls-library", "OpenSSL (%s %s)" % osv, ossl, path, line, "yes" if capable else "no",
                          "system OpenSSL of the final image"))
    if not capable:
        terminator = name in TLS_TERMINATORS or base in TLS_TERMINATORS
        res.findings.append(hit("docker.openssl-old", path, line, algorithm="TLS",
                                detail="%s:%s uses %s %s with OpenSSL %s" % (name, tag, osv[0], osv[1], ossl),
                                tier="high" if terminator else None,
                                reason=("This image runs a TLS server whose OpenSSL (%s) has no ML-KEM, so it cannot "
                                        "offer X25519MLKEM768 to clients." % ossl) if terminator else None))


# --------------------------------------------------------------- environment-style settings (any text file)
def _check_env_text(path: str, line: int, s: str, res: FileResult) -> None:
    for m in re.finditer(r"GODEBUG[=:\s\"']+([^\s\"']+)", s):
        if _godebug_off(m.group(1)):
            res.findings.append(hit("cfg.godebug-env", path, line, detail=m.group(1)))
    m = re.search(r"--tls-max-v1\.[0-2]\b", s)
    if m:
        res.findings.append(hit("cfg.node-tls-max", path, line, detail=m.group(0)))
    m = re.search(r"jdk\.tls\.namedGroups\s*[=:]\s*[\"']?([^\s\"']+)", s)
    if m and "mlkem" not in m.group(1).lower():
        res.findings.append(hit("cfg.jdk-groups", path, line, detail=m.group(1)))
    m = re.search(r"jdk\.tls\.(?:client|server)\.protocols\s*[=:]\s*[\"']?([^\s\"']+)", s)
    if m and "TLSv1.3" not in m.group(1):
        res.findings.append(hit("cfg.jdk-protocols", path, line, detail=m.group(0)))


COMPOSE_NAME = re.compile(r"(?:^|/)(?:docker-)?compose(?:[\w.-]*)?\.ya?ml$|\.compose\.ya?ml$")


def _runs_containers(path: str, text: str) -> bool:
    """Compose files and Kubernetes manifests name images that run in
    production. CI pipeline files (GitHub, GitLab, CircleCI and others) also
    use `image:`, but for build containers, so they are not matched."""
    if not path.endswith((".yml", ".yaml")):
        return False
    if COMPOSE_NAME.search(path.lower()):
        return True
    return bool(re.search(r"(?m)^apiVersion:\s*\S", text) and re.search(r"(?m)^kind:\s*\S", text))


def check_settings(path: str, text: str, res: FileResult) -> None:
    """YAML, TOML, properties, shell and env-template files."""
    compose_like = _runs_containers(path, text)
    for i, line in enumerate(text.split("\n"), 1):
        if compose_like:
            im = re.match(r"^[ \t]*-?[ \t]*image:[ \t]*[\"']?([^\s\"'#]+:[^\s\"'#]+|[a-z0-9][\w./-]*)[\"']?[ \t]*$", line)
            if im and not im.group(1).startswith(("{", "[")):
                res.facts.append(Fact("image", _parse_image(im.group(1))[0], _parse_image(im.group(1))[1], path, i, "n/a"))
                analyze_runtime_image(path, i, im.group(1), res)
        if "GODEBUG" in line or "--tls-max-v1" in line or "jdk.tls." in line:
            _check_env_text(path, i, line, res)
        m = re.search(r"\b(ssl-protocols|ssl-ecdh-curve)\s*:\s*[\"']?([^\"'\n#]+)", line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if (key == "ssl-protocols" and "TLSv1.3" not in val) or (key == "ssl-ecdh-curve" and val.lower() != "auto" and "mlkem" not in val.lower()):
                res.findings.append(hit("cfg.ingress-nginx", path, i, detail="%s: %s" % (key, val)))
        m = re.search(r"\b(?:ssl_policy|SslPolicy|sslPolicy)\b\s*[:=]\s*[\"']?(ELBSecurityPolicy-[\w-]+)", line)
        if m and "-PQ-" not in m.group(1):
            res.findings.append(hit("cloud.aws-elb-policy", path, i, detail=m.group(1)))
        m = re.search(r"\b(maxVersion|max_version|tls_maximum_protocol_version)\s*[:=]\s*[\"']?(VersionTLS1[0-2]|TLSv1_[0-2]|TLSv1\.[0-2])\b", line)
        if m:
            res.findings.append(hit("cfg.tls-max-12", path, i, detail=m.group(0).strip()))
    for key, rule in (("curvePreferences", "cfg.traefik-curves"), ("ecdh_curves", "cfg.envoy-curves")):
        for m in re.finditer(r"(?m)^([ \t]*-?[ \t]*)%s[ \t]*[:=][ \t]*(.*)$" % key, text):
            inline = m.group(2).strip()
            items: List[str] = []
            if inline and not inline.startswith("#"):
                items = re.findall(r"[\w.]+", inline)
            else:
                indent = len(m.group(1).replace("-", " "))
                for nxt in text[m.end():].split("\n")[1:]:
                    lm = re.match(r"^([ \t]*)-[ \t]*[\"']?([\w.]+)", nxt)
                    if not lm or len(lm.group(1)) < indent:
                        if nxt.strip() == "" or nxt.strip().startswith("#"):
                            continue
                        break
                    items.append(lm.group(2))
            if items and not any("mlkem" in x.lower() for x in items):
                res.findings.append(hit(rule, path, _line(text, m.start()), detail=", ".join(items)))


# --------------------------------------------------------------- lockfiles and manifests
DEP_SECTION = re.compile(r"^(?:target\..+\.)?(dependencies|dev-dependencies|build-dependencies)(?:\.([\w-]+))?$")
# Crates that always speak TLS through rustls, so depending on them is runtime use.
RUSTLS_ALWAYS = {"rustls", "tokio-rustls", "hyper-rustls", "quinn", "ureq"}


def cargo_manifest_deps(text: str) -> Tuple[Dict[str, bool], Dict[str, bool]]:
    """Parse a Cargo.toml into (runtime deps, workspace deps), each mapping a
    crate name to whether its entry mentions rustls. Dev, build and optional
    dependencies are left out of the runtime map."""
    runtime: Dict[str, bool] = {}
    workspace: Dict[str, bool] = {}
    section, table = "", ""
    entries: List[Tuple[str, str, str]] = []  # (section, name, text)
    for raw in text.split("\n"):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            hdr = line.strip("[] ").replace("'", "").replace('"', "")
            section, table = "", ""
            m = DEP_SECTION.match(hdr)
            if m:
                section, table = m.group(1), m.group(2) or ""
            elif hdr == "workspace.dependencies":
                section = "workspace"
            elif hdr.startswith("workspace.dependencies."):
                section, table = "workspace", hdr.split(".", 2)[2]
            if table:
                entries.append((section, table, ""))
            continue
        if not section:
            continue
        if table:
            name, body = entries[-1][1], entries[-1][2] + " " + line
            entries[-1] = (section, name, body)
            continue
        m = re.match(r"^([\w-]+)(\.workspace)?\s*=\s*(.*)$", line)
        if m:
            entries.append((section, m.group(1), m.group(3) + (" workspace = true" if m.group(2) else "")))
    for sec, name, body in entries:
        mentions = "rustls" in name or "rustls" in body or name in RUSTLS_ALWAYS
        if sec == "workspace":
            workspace[name] = mentions
        elif sec == "dependencies" and not re.search(r"\boptional\s*=\s*true\b", body):
            runtime[name] = mentions
    return runtime, workspace


def cargo_workspace_uses_rustls(manifests: List[str]) -> bool:
    """True when any manifest uses rustls at runtime, resolving
    `name.workspace = true` against [workspace.dependencies]."""
    parsed = [cargo_manifest_deps(t) for t in manifests]
    ws: Dict[str, bool] = {}
    for _, w in parsed:
        ws.update(w)
    for runtime, _ in parsed:
        for name, mentions in runtime.items():
            if mentions or ws.get(name, False) or name in RUSTLS_ALWAYS:
                return True
    return False


def cargo_manifest_uses_rustls(text: str) -> bool:
    return cargo_workspace_uses_rustls([text])


def check_cargo_lock(path: str, text: str, res: FileResult) -> None:
    pkgs: Dict[str, List[str]] = {}
    lines: Dict[Tuple[str, str], int] = {}
    for m in re.finditer(r'(?m)^\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"', text):
        pkgs.setdefault(m.group(1), []).append(m.group(2))
        lines.setdefault((m.group(1), m.group(2)), _line(text, m.start(2)))
    for v in pkgs.get("rustls", []):
        vt = _vtuple(v) or (0,)
        line = lines[("rustls", v)]
        if vt < RUSTLS_PQ:
            st = "no"
            detail = "rustls " + v + (" (hybrid supported at low priority)" if vt >= RUSTLS_PQ_LOW else "")
            res.findings.append(hit("rust.rustls-old", path, line, algorithm="TLS", detail=detail))
        elif "aws-lc-rs" not in pkgs and "ring" in pkgs:
            st = "no"
            res.findings.append(hit("rust.rustls-ring-only", path, line, algorithm="TLS", detail="rustls " + v))
        else:
            st = "yes" if "aws-lc-rs" in pkgs else "unknown"
        res.facts.append(Fact("tls-library", "rustls", v, path, line, st))
    for name in ("aws-lc-rs", "ring", "openssl", "rsa", "x25519-dalek", "ed25519-dalek", "ml-kem", "ml-dsa"):
        for v in pkgs.get(name, []):
            res.facts.append(Fact("library", name, v, path, lines[(name, v)], "n/a"))


PY_CRYPTO_LIBS = ("cryptography", "pycryptodome", "pycryptodomex", "pyopenssl", "paramiko", "pyjwt", "python-jose", "jwcrypto")


def check_python_deps(path: str, text: str, res: FileResult) -> None:
    low = path.lower()
    found: Dict[str, Tuple[str, int]] = {}
    if low.endswith(".lock") or low.endswith("uv.lock"):
        for m in re.finditer(r'(?m)^name = "([^"]+)"\s*\nversion = "([^"]+)"', text):
            if m.group(1).lower() in PY_CRYPTO_LIBS:
                found.setdefault(m.group(1).lower(), (m.group(2), _line(text, m.start())))
        if low.endswith("pipfile.lock"):
            try:
                data = json.loads(text)
                for section in ("default",):
                    for name, meta in (data.get(section) or {}).items():
                        if name.lower() in PY_CRYPTO_LIBS and isinstance(meta, dict):
                            found.setdefault(name.lower(), (str(meta.get("version", "")).lstrip("="), _find_line(text, '"%s"' % name)))
            except ValueError:
                pass
    else:
        for m in re.finditer(r"(?mi)^[ \t]*[\"']?(%s)\b(?:\[[^\]]*\])?[ \t]*(==|>=|~=|<=|>|<)?[ \t]*([0-9][\w.]*)?" %
                             "|".join(re.escape(x) for x in PY_CRYPTO_LIBS), text):
            found.setdefault(m.group(1).lower(), ((m.group(2) or "") + (m.group(3) or ""), _line(text, m.start())))
    for name, (ver, line) in found.items():
        note = ""
        if name == "cryptography":
            vt = _vtuple(ver.lstrip("=<>~"))
            if vt and vt[0] < 48:
                note = "ML-KEM and ML-DSA arrive in 48.0.0 for the standard OpenSSL wheels"
        res.facts.append(Fact("library", name, ver or "unpinned", path, line, "n/a", note))


def check_gemfile_lock(path: str, text: str, res: FileResult) -> None:
    for name in ("openssl", "jwt", "rbnacl", "ed25519", "x25519"):
        m = re.search(r"(?m)^    %s \(([^)]+)\)" % re.escape(name), text)
        if m:
            note = ""
            if name == "openssl":
                vt = _vtuple(m.group(1))
                note = "SSLContext#groups= arrives in 4.0.0" if vt and vt[0] < 4 else "has SSLContext#groups="
            res.facts.append(Fact("library", "ruby " + name, m.group(1), path, _line(text, m.start()), "n/a", note))


def check_composer(path: str, text: str, res: FileResult) -> None:
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    for section in ("require", "packages"):
        sec = data.get(section)
        items = sec.items() if isinstance(sec, dict) else ((p.get("name"), p.get("version")) for p in sec or [] if isinstance(p, dict))
        for name, ver in items:
            if isinstance(name, str) and name in ("phpseclib/phpseclib", "firebase/php-jwt", "web-token/jwt-framework",
                                                  "lcobucci/jwt", "paragonie/sodium_compat", "defuse/php-encryption"):
                res.facts.append(Fact("library", name, str(ver), path, _find_line(text, '"%s"' % name), "n/a"))


def check_jvm_build(path: str, text: str, res: FileResult) -> None:
    for m in re.finditer(r"(bcprov|bctls|bcpkix)-jdk\d+on[\"']?\s*(?:</artifactId>\s*<version>|:)\s*([\w.${}-]+)", text):
        note = ""
        vt = _vtuple(m.group(2))
        if m.group(1) == "bcprov" and vt and vt[:2] < (1, 79):
            note = "ML-KEM, ML-DSA and SLH-DSA arrive in Bouncy Castle 1.79"
        if m.group(1) == "bctls" and vt:
            note = ("BCJSSE lists X25519MLKEM768 first by default from 1.87" if vt[:2] < (1, 87)
                    else "BCJSSE lists X25519MLKEM768 first by default")
        res.facts.append(Fact("library", "Bouncy Castle " + m.group(1), m.group(2), path, _line(text, m.start()), "n/a", note))
    for m in re.finditer(r"<(?:maven\.compiler\.release|java\.version|maven\.compiler\.target|release)>\s*(\d+)\s*<", text):
        res.facts.append(Fact("runtime", "Java compile target", m.group(1), path, _line(text, m.start()), "unknown",
                              "compile target only; the JDK you deploy decides TLS"))
    for m in re.finditer(r"JavaLanguageVersion\.of\(\s*(\d+)\s*\)", text):
        res.facts.append(Fact("runtime", "Java toolchain", m.group(1), path, _line(text, m.start()), "unknown",
                              "build toolchain; the JDK you deploy decides TLS"))


def check_dotnet_project(path: str, text: str, res: FileResult) -> None:
    for m in re.finditer(r"<TargetFrameworks?>\s*([^<]+)<", text):
        for tf in m.group(1).split(";"):
            tf = tf.strip()
            v = re.match(r"net(\d+)\.\d+", tf)
            note = ""
            if v:
                note = "MLKem and MLDsa need .NET 10 or later" if int(v.group(1)) < 10 else "has MLKem and MLDsa (OpenSSL 3.5+ or Windows CNG with PQC)"
            res.facts.append(Fact("runtime", ".NET target", tf, path, _line(text, m.start()), "unknown", note))
