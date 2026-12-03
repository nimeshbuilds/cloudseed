"""The shared Envoy Gateway offers the hybrid post-quantum group X25519MLKEM768 first outside FIPS, and the FIPS
profile renders exactly as before.

Envoy's built-in server default is X25519:P-256 (source/common/tls/server_context_config_impl.cc), so without a
ClientTrafficPolicy setting tls.ecdhCurves the gateway never negotiates a hybrid key exchange.

The render tests are offline and stdlib only. The handshake test needs a local Envoy binary and an OpenSSL 3.5+ client
and skips cleanly without them:
    CLOUDSEED_TEST_ENVOY=/path/to/envoy   (the version envoy-gateway's chart deploys)
    CLOUDSEED_TEST_EGCTL=/path/to/egctl   (optional: translate the policy with envoy-gateway's own translator)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("CLOUDSEED_HOME", tempfile.mkdtemp(prefix="cloudseed-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cloudseed import clouds, paths, platform as pl  # noqa: E402

HYBRID_CURVES = ["X25519MLKEM768", "X25519", "P-256"]
OUTPUTS = {"kubernetes_cluster_name": "c1", "vpc_id": "vpc-1", "resource_group_name": "rg", "tenant_id": "tid",
           "subscription_id": "sid"}
TARGETS = (("vmware", "rke2"), ("vmware", "kubeadm"), ("aws", "eks"), ("gcp", "gke"), ("azure", "aks"))

# The FIPS profile as the revision before the hybrid policy rendered it (every target, see _profile_render). If this
# changes, the FIPS output changed: that needs its own review, it is not a side effect to re-pin.
FIPS_RENDER_SHA256 = "ace861021dc238e83085ad1733747088bfd8f19c6745cc576e92972da8a9647a"
FIPS_TLS_MANIFEST = """apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: cloudseed-fips-tls, namespace: cloudseed}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: cloudseed}]
  tls:
    minVersion: "1.2"
    maxVersion: "1.3"
    ciphers: [ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256]
    ecdhCurves: [P-256, P-384]
"""


def _ctx(target: str, distro: str, fips: bool) -> pl.Cluster:
    env = paths.Env(target, f"pqrender{distro}{'f' if fips else ''}")
    env.create_dirs()
    cfg = {"env": env.name, "region": "us-east-1", "network_cidr": "10.100.0.0/24",
           "vars": {"fips_mode": fips, "project_id": "proj", "subscription_id": "sid"}}
    return pl.Cluster(clouds.get(target), env, cfg, dict(OUTPUTS, kubernetes_distro=distro), env.dir / "kubeconfig")


def _profile_render(fips: bool) -> str:
    """Every manifest `cs platform install envoy-gateway` applies after the chart, for every target, in one profile."""
    out = []
    for target, distro in TARGETS:
        c = _ctx(target, distro, fips)
        posts = pl._posts_of(pl.CATALOG["envoy-gateway"], c)
        out.append(f"### {target}/{distro} fips={fips} posts={posts}\n")
        for name in posts:
            out.append(f"#### {name}\n{pl.render_manifest(name, c)}")
    return "".join(out)


def _flow_list(text: str, key: str) -> list[str]:
    m = re.search(rf"(?m)^\s*{key}:\s*\[([^\]]*)\]", text)
    return [x.strip() for x in m.group(1).split(",")] if m else []


class FipsProfileUnchangedTests(unittest.TestCase):
    def test_fips_render_is_byte_identical_to_the_base_revision(self):
        text = _profile_render(fips=True)
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), FIPS_RENDER_SHA256)
        self.assertNotIn("X25519MLKEM768", text)
        self.assertNotIn("cloudseed-pq-tls", text)

    def test_fips_policy_text_is_unchanged(self):
        self.assertEqual(pl.POST_MANIFESTS["envoy-fips-tls"], FIPS_TLS_MANIFEST)
        self.assertEqual(pl.CATALOG["envoy-gateway"]["post_fips"], ["envoy-fips-tls"])
        for target, distro in TARGETS:
            self.assertEqual(pl._posts_of(pl.CATALOG["envoy-gateway"], _ctx(target, distro, True)),
                             ["cloudseed-gateway", "envoy-fips-tls"], target)


class NonFipsHybridPolicyTests(unittest.TestCase):
    def test_non_fips_applies_the_hybrid_policy_with_the_exact_curve_order(self):
        for target, distro in TARGETS:
            c = _ctx(target, distro, False)
            posts = pl._posts_of(pl.CATALOG["envoy-gateway"], c)
            self.assertEqual(posts, ["cloudseed-gateway", "envoy-pq-tls"], target)
            text = pl.render_manifest("envoy-pq-tls", c)
            self.assertEqual(pl._manifest_objects(text), [("ClientTrafficPolicy", "cloudseed-pq-tls", "cloudseed")])
            self.assertIn("apiVersion: gateway.envoyproxy.io/v1alpha1\n", text)
            self.assertIn("targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: cloudseed}]", text)
            self.assertEqual(_flow_list(text, "ecdhCurves"), HYBRID_CURVES)
            # TLS versions and cipher suites stay envoy-gateway's defaults: only the key exchange groups change
            self.assertNotIn("minVersion", text)
            self.assertNotIn("ciphers", text)

    def test_the_two_policies_never_target_the_gateway_together(self):
        """Two ClientTrafficPolicies on one Gateway conflict (only the older one applies)."""
        for fips in (False, True):
            posts = pl._posts_of(pl.CATALOG["envoy-gateway"], _ctx("aws", "eks", fips))
            self.assertEqual(len({"envoy-fips-tls", "envoy-pq-tls"} & set(posts)), 1, fips)

    def test_uninstall_removes_the_hybrid_policy_before_its_namespace(self):
        every = pl._posts_of(pl.CATALOG["envoy-gateway"], _ctx("aws", "eks", True), every=True)
        self.assertIn("envoy-pq-tls", every)
        order = list(reversed(every))
        self.assertLess(order.index("envoy-pq-tls"), order.index("cloudseed-gateway"))

    def test_the_policy_lands_in_the_namespace_the_gateway_manifest_creates(self):
        gateway = pl._manifest_objects(pl.POST_MANIFESTS["cloudseed-gateway"])
        self.assertIn(("Gateway", "cloudseed", "cloudseed"), gateway)
        self.assertIn(("Namespace", "cloudseed", ""), gateway)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _openssl_35() -> str | None:
    exe = shutil.which("openssl")
    if not exe:
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    return exe if m and (int(m.group(1)), int(m.group(2))) >= (3, 5) else None


@unittest.skipUnless(os.environ.get("CLOUDSEED_TEST_ENVOY"), "set CLOUDSEED_TEST_ENVOY to a local Envoy binary")
@unittest.skipUnless(_openssl_35(), "needs an OpenSSL 3.5+ client (ML-KEM support)")
class HybridHandshakeTests(unittest.TestCase):
    """Start Envoy with the rendered policy on a benign self-signed certificate and handshake against it."""

    @classmethod
    def setUpClass(cls):
        cls.envoy = os.environ["CLOUDSEED_TEST_ENVOY"]
        cls.openssl = _openssl_35()
        cls.tmp = Path(tempfile.mkdtemp(prefix="cloudseed-pq-"))
        subprocess.run([cls.openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "1", "-subj", "/CN=gw.example.test", "-addext",
                        "subjectAltName=DNS:gw.example.test,DNS:*.example.test",
                        "-keyout", str(cls.tmp / "key.pem"), "-out", str(cls.tmp / "cert.pem")],
                       check=True, capture_output=True)
        policy = pl.render_manifest("envoy-pq-tls", _ctx("vmware", "rke2", False))
        cls.tls_params, cls.translated_by = cls._tls_params(policy)
        cls.procs = []
        cls.hybrid_port = cls._start_envoy("hybrid", cls.tls_params)
        cls.default_port = cls._start_envoy("default", {})   # Envoy's own defaults: the behaviour before this change

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _tls_params(cls, policy: str) -> tuple[dict, str]:
        """tls_params of the HTTPS listener's DownstreamTlsContext: from envoy-gateway's translator when
        CLOUDSEED_TEST_EGCTL is set, otherwise mapped by hand (ecdhCurves -> tls_params.ecdh_curves)."""
        egctl = os.environ.get("CLOUDSEED_TEST_EGCTL")
        if not egctl:
            return {"ecdhCurves": _flow_list(policy, "ecdhCurves")}, "hand-mapped"
        crt = base64.b64encode((cls.tmp / "cert.pem").read_bytes()).decode()
        key = base64.b64encode((cls.tmp / "key.pem").read_bytes()).decode()
        gateway = [d for d in re.split(r"(?m)^---\s*$", pl.POST_MANIFESTS["cloudseed-gateway"])
                   if re.search(r"(?m)^kind: (GatewayClass|Gateway)$", d)]
        gateway = [re.sub(r"\s*parametersRef:.*", "", d).replace("{platform_domain}", "example.test") for d in gateway]
        secret = ("apiVersion: v1\nkind: Secret\nmetadata: {name: cloudseed-wildcard-tls, namespace: cloudseed}\n"
                  f"type: kubernetes.io/tls\ndata: {{tls.crt: {crt}, tls.key: {key}}}\n")
        src = cls.tmp / "resources.yaml"
        src.write_text("---\n".join(gateway + [secret, policy]))
        out = subprocess.run([egctl, "x", "translate", "--from", "gateway-api", "--to", "gateway-api,xds", "-t", "listener",
                              "-o", "json", "-f", str(src)], check=True, capture_output=True, text=True).stdout
        data = json.loads(out)
        status = data["clientTrafficPolicies"][0]["status"]["ancestors"][0]["conditions"]
        assert any(c["type"] == "Accepted" and c["status"] == "True" for c in status), status
        for dump in data["xds"].values():
            for lst in dump.get("dynamicListeners", []):
                listener = lst["activeState"]["listener"]
                for chain in listener.get("filterChains", []):
                    ts = chain.get("transportSocket", {}).get("typedConfig", {})
                    if ts.get("@type", "").endswith("DownstreamTlsContext"):
                        return ts["commonTlsContext"]["tlsParams"], "egctl"
        raise AssertionError("egctl produced no TLS listener")

    @classmethod
    def _start_envoy(cls, name: str, tls_params: dict) -> int:
        port, admin = _free_port(), _free_port()
        common = {"tlsCertificates": [{"certificateChain": {"filename": str(cls.tmp / "cert.pem")},
                                       "privateKey": {"filename": str(cls.tmp / "key.pem")}}]}
        if tls_params:
            common["tlsParams"] = tls_params
        hcm = {"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
               "statPrefix": name, "httpFilters": [{"name": "envoy.filters.http.router", "typedConfig": {
                   "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}],
               "routeConfig": {"virtualHosts": [{"name": "ok", "domains": ["*"], "routes": [
                   {"match": {"prefix": "/"}, "directResponse": {"status": 200, "body": {"inlineString": "ok\n"}}}]}]}}
        bootstrap = {
            "admin": {"address": {"socketAddress": {"address": "127.0.0.1", "portValue": admin}}},
            "staticResources": {"listeners": [{
                "name": name, "address": {"socketAddress": {"address": "127.0.0.1", "portValue": port}},
                "filterChains": [{"filters": [{"name": "envoy.filters.network.http_connection_manager", "typedConfig": hcm}],
                                  "transportSocket": {"name": "envoy.transport_sockets.tls", "typedConfig": {
                                      "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                                      "commonTlsContext": common}}}]}]}}
        cfg = cls.tmp / f"{name}.json"
        cfg.write_text(json.dumps(bootstrap))
        log = open(cls.tmp / f"{name}.log", "w")
        p = subprocess.Popen([cls.envoy, "-c", str(cfg), "--base-id", str(port), "-l", "warning"], stdout=log, stderr=log)
        cls.procs.append(p)
        for _ in range(100):
            if p.poll() is not None:
                raise AssertionError(f"envoy ({name}) exited: {(cls.tmp / f'{name}.log').read_text()}")
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    return port
            time.sleep(0.1)
        raise AssertionError(f"envoy ({name}) did not listen")

    def _handshake(self, port: int, groups: str, tls13: bool = True) -> tuple[bool, str]:
        cmd = [self.openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "gw.example.test",
               "-groups", groups, "-tls1_3" if tls13 else "-tls1_2", "-CAfile", str(self.tmp / "cert.pem")]
        r = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=30)
        out = r.stdout + r.stderr
        ok = r.returncode == 0 and "Verify return code: 0 (ok)" in out and "Cipher is (NONE)" not in out
        m = re.search(r"Negotiated TLS1\.3 group: (\S+)|Peer Temp Key: (?:ECDH, )?([^,\s]+)", out)
        return ok, (m.group(1) or m.group(2)) if m else ""

    def test_policy_was_translated_with_the_exact_order(self):
        self.assertEqual(self.tls_params.get("ecdhCurves"), HYBRID_CURVES, self.translated_by)

    def test_hybrid_client_negotiates_x25519mlkem768(self):
        self.assertEqual(self._handshake(self.hybrid_port, "X25519MLKEM768"), (True, "X25519MLKEM768"))

    def test_client_offering_hybrid_and_classical_gets_hybrid(self):
        self.assertEqual(self._handshake(self.hybrid_port, "X25519MLKEM768:X25519"), (True, "X25519MLKEM768"))

    def test_classical_clients_still_connect(self):
        self.assertEqual(self._handshake(self.hybrid_port, "X25519"), (True, "X25519"))
        self.assertEqual(self._handshake(self.hybrid_port, "P-256"), (True, "prime256v1"))
        # TLS 1.2 (no hybrid groups there); the client lists P-256 because the benign test cert is ECDSA P-256
        self.assertEqual(self._handshake(self.hybrid_port, "X25519:P-256", tls13=False), (True, "X25519"))

    def test_envoy_default_offers_no_hybrid_group(self):
        """Control: without the policy (Envoy's X25519:P-256 default) a hybrid-only client cannot connect."""
        ok, _ = self._handshake(self.default_port, "X25519MLKEM768")
        self.assertFalse(ok)
        self.assertEqual(self._handshake(self.default_port, "X25519MLKEM768:X25519"), (True, "X25519"))


if __name__ == "__main__":
    unittest.main()
