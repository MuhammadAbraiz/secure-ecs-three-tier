"""Tests for the PRE_SCALE_UP signature check.

ECS, ECR and Signer are stubbed, and the signatures are made here with a
throwaway certificate chain whose root the tests swap in for AWS's. Every
check the handler makes has a case that breaks exactly that one thing.

Run: pytest bootstrap/functions/signature_check (needs boto3 and
cryptography; no AWS calls).
"""

import base64
import hashlib
import io
import json
import os
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

os.environ.update(
    ACCOUNT_ID="111122223333",
    AWS_REGION="us-east-1",
    AWS_DEFAULT_REGION="us-east-1",
    SIGNING_PROFILE_ARN="arn:aws:signer:us-east-1:111122223333:/signing-profiles/good",
    REPOSITORY_PREFIX="taskapp/",
)

import handler  # noqa: E402

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)
D = "sha256:" + "a" * 64
REG = "111122223333.dkr.ecr.us-east-1.amazonaws.com/"
PROFILE_VERSION = os.environ["SIGNING_PROFILE_ARN"] + "/v1"
JOB = "arn:aws:signer:us-east-1:111122223333:/signing-jobs/job-1"
EVENT = {"lifecycleStage": "PRE_SCALE_UP", "executionDetails": {"targetServiceRevisionArn": "arn:x"}}


# ---------- a throwaway PKI shaped like AWS Signer's ----------
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, key, issuer, issuer_key, ca, start, days, eku=True, path_length=None, usage=None, extra=()):
    if usage is None:
        usage = {"digital_signature": True, "key_cert_sign": ca, "crl_sign": ca}
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
        .add_extension(_usage(**usage), critical=True)
    )
    if not ca and eku:
        usages = eku if isinstance(eku, list) else [ExtendedKeyUsageOID.CODE_SIGNING]
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=True)
    for extension, critical in extra:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(issuer_key, hashes.SHA384())


def _usage(digital_signature=False, key_cert_sign=False, crl_sign=False):
    return x509.KeyUsage(
        digital_signature=digital_signature, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=key_cert_sign, crl_sign=crl_sign,
        encipher_only=False, decipher_only=False,
    )


def _key():
    return ec.generate_private_key(ec.SECP384R1())


ROOT_KEY, INT_KEY, LEAF_KEY = _key(), _key(), _key()
START = NOW - timedelta(days=1)
ROOT = _cert("Test Root", ROOT_KEY, "Test Root", ROOT_KEY, True, START - timedelta(days=30), 3650)
INTERMEDIATE = _cert("Test Int", INT_KEY, "Test Root", ROOT_KEY, True, START - timedelta(days=10), 365, path_length=0)
LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, False, START, 3)


def _ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def _b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def envelope(digest=D, chain=None, leaf_key=LEAF_KEY, signed_at=None, expiry=None, **header_overrides):
    signed_at = signed_at or NOW - timedelta(hours=1)
    header = {
        "alg": "ES384",
        "cty": handler.PAYLOAD_TYPE,
        "crit": sorted(handler.KNOWN_CRITICAL),
        "io.cncf.notary.signingScheme": "notary.x509.signingAuthority",
        "io.cncf.notary.authenticSigningTime": _ts(signed_at),
        "io.cncf.notary.expiry": _ts(expiry or NOW + timedelta(days=700)),
        "io.cncf.notary.verificationPlugin": "com.amazonaws.signer.notation.plugin",
        "com.amazonaws.signer.signingProfileVersion": PROFILE_VERSION,
        "com.amazonaws.signer.signingJob": JOB,
    }
    header.update(header_overrides)
    header = {k: v for k, v in header.items() if v is not None}
    protected = _b64(json.dumps(header).encode())
    payload = _b64(json.dumps({"targetArtifact": {"digest": digest, "mediaType": "x", "size": 1}}).encode())
    r, s = decode_dss_signature(leaf_key.sign(f"{protected}.{payload}".encode(), ec.ECDSA(hashes.SHA384())))
    signature = _b64(r.to_bytes(48, "big") + s.to_bytes(48, "big"))
    certs = chain if chain is not None else [LEAF, INTERMEDIATE, ROOT]
    x5c = [base64.b64encode(c.public_bytes(Encoding.DER)).decode() for c in certs]
    return json.dumps({"protected": protected, "payload": payload, "signature": signature, "header": {"x5c": x5c}}).encode()


@pytest.fixture(autouse=True)
def trust_test_root(monkeypatch):
    monkeypatch.setattr(handler, "TRUSTED_ROOT", ROOT)


# ---------- the offline verification, one broken thing at a time ----------
def test_a_good_signature_verifies():
    found = handler.verify_envelope(envelope(), D, NOW)
    assert found["profile_version"] == PROFILE_VERSION and found["job"] == JOB


def test_an_intermediate_limited_to_code_signing_verifies():
    handler.verify_envelope(envelope(chain=[LEAF, CODE_ONLY_INT, ROOT]), D, NOW)


def _tamper(env, field, value):
    j = json.loads(env)
    j[field] = value
    return json.dumps(j).encode()


OTHER_KEY = _key()
FOREIGN_ROOT = _cert("Evil Root", OTHER_KEY, "Evil Root", OTHER_KEY, True, START - timedelta(days=30), 3650)
FOREIGN_INT = _cert("Test Int", INT_KEY, "Evil Root", OTHER_KEY, True, START, 365)
NO_EKU_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, False, START, 3, eku=False)
CA_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, True, START, 3)
CERT_SIGNING_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, False, START, 3, usage={"digital_signature": True, "key_cert_sign": True})
NO_SIGNING_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, False, START, 3, usage={"key_cert_sign": False})
SERVER_AUTH_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, False, START, 3, eku=[ExtendedKeyUsageOID.CODE_SIGNING, ExtendedKeyUsageOID.SERVER_AUTH])
UNKNOWN_CRITICAL_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Int", INT_KEY, False, START, 3, extra=[(x509.OCSPNoCheck(), True)])
NO_CERT_SIGN_INT = _cert("Test Int", INT_KEY, "Test Root", ROOT_KEY, True, START - timedelta(days=10), 365, usage={"digital_signature": True})
# A second CA under an intermediate whose path length is 0: one CA too many.
SUB_KEY = _key()
SUB_CA = _cert("Test Sub", SUB_KEY, "Test Int", INT_KEY, True, START - timedelta(days=5), 365)
SUB_LEAF = _cert("Test Leaf", LEAF_KEY, "Test Sub", SUB_KEY, False, START, 3)
# An intermediate that only allows TLS server certificates below it.
TLS_ONLY_INT = _cert("Test Int", INT_KEY, "Test Root", ROOT_KEY, True, START - timedelta(days=10), 365, path_length=0,
                     extra=[(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), True)])
CODE_ONLY_INT = _cert("Test Int", INT_KEY, "Test Root", ROOT_KEY, True, START - timedelta(days=10), 365, path_length=0,
                      extra=[(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)])

REFUSED = [
    ("signature for another image", lambda: envelope(digest="sha256:" + "b" * 64)),
    ("signed by a key that isn't the leaf's", lambda: envelope(leaf_key=OTHER_KEY)),
    ("chain ends at another root", lambda: envelope(chain=[LEAF, FOREIGN_INT, FOREIGN_ROOT])),
    ("chain with only the leaf", lambda: envelope(chain=[LEAF])),
    ("leaf not issued by the intermediate", lambda: envelope(chain=[LEAF, ROOT])),
    ("leaf without code-signing usage", lambda: envelope(chain=[NO_EKU_LEAF, INTERMEDIATE, ROOT])),
    ("leaf marked as a CA", lambda: envelope(chain=[CA_LEAF, INTERMEDIATE, ROOT])),
    ("leaf key may also sign certificates", lambda: envelope(chain=[CERT_SIGNING_LEAF, INTERMEDIATE, ROOT])),
    ("leaf key usage without digital signature", lambda: envelope(chain=[NO_SIGNING_LEAF, INTERMEDIATE, ROOT])),
    ("leaf also allowed for TLS servers", lambda: envelope(chain=[SERVER_AUTH_LEAF, INTERMEDIATE, ROOT])),
    ("leaf with an unknown critical extension", lambda: envelope(chain=[UNKNOWN_CRITICAL_LEAF, INTERMEDIATE, ROOT])),
    ("intermediate not allowed to sign certificates", lambda: envelope(chain=[LEAF, NO_CERT_SIGN_INT, ROOT])),
    ("intermediate limited to TLS servers", lambda: envelope(chain=[LEAF, TLS_ONLY_INT, ROOT])),
    ("one CA more than the path length allows", lambda: envelope(chain=[SUB_LEAF, SUB_CA, INTERMEDIATE, ROOT])),
    ("chain longer than AWS Signer's", lambda: envelope(chain=[LEAF, INTERMEDIATE, INTERMEDIATE, INTERMEDIATE, INTERMEDIATE, ROOT])),
    ("no expiry at all", lambda: envelope(crit=sorted(handler.KNOWN_CRITICAL - {"io.cncf.notary.expiry"}), **{"io.cncf.notary.expiry": None})),
    ("expired signature", lambda: envelope(expiry=NOW - timedelta(seconds=1))),
    ("signed before the leaf was valid", lambda: envelope(signed_at=START - timedelta(hours=1))),
    ("signing time in the future", lambda: envelope(signed_at=NOW + timedelta(hours=1))),
    ("another signing profile", lambda: envelope(**{"com.amazonaws.signer.signingProfileVersion": "arn:aws:signer:us-east-1:111122223333:/signing-profiles/goodbye/v1"})),
    ("signing job from another account", lambda: envelope(**{"com.amazonaws.signer.signingJob": "arn:aws:signer:us-east-1:999999999999:/signing-jobs/x"})),
    ("unknown critical header", lambda: envelope(crit=sorted(handler.KNOWN_CRITICAL) + ["io.cncf.notary.newThing"])),
    ("critical header missing", lambda: envelope(**{"io.cncf.notary.expiry": None})),
    ("wrong algorithm", lambda: envelope(alg="ES256")),
    ("wrong signing scheme", lambda: envelope(**{"io.cncf.notary.signingScheme": "notary.x509"})),
    ("truncated signature", lambda: _tamper(envelope(), "signature", "AAAA")),
    ("payload swapped after signing", lambda: _tamper(envelope(), "payload", json.loads(envelope(digest=D))["payload"][:-2] + "fQ")),
]


@pytest.mark.parametrize("case, make", REFUSED, ids=[c[0] for c in REFUSED])
def test_refused(case, make):
    with pytest.raises((handler.Refused, ValueError)):
        handler.verify_envelope(make(), D, NOW)


def test_certificate_hashes_pair_each_cert_with_its_issuer():
    tbs = [hashlib.sha384(c.tbs_certificate_bytes).hexdigest() for c in (LEAF, INTERMEDIATE, ROOT)]
    assert handler.certificate_hashes([LEAF, INTERMEDIATE, ROOT]) == [tbs[0] + tbs[1], tbs[1] + tbs[2], tbs[2] + tbs[2]]


# ---------- the whole hook, with AWS stubbed ----------
class FakeEcs:
    def __init__(self, resolved=None, task_definition=None):
        # By default the task definition names the same images ECS reports.
        if task_definition is None:
            task_definition = [(i["containerName"], i["image"]) for i in resolved or []]
        self.resolved, self.task_definition = resolved, task_definition

    def describe_service_revisions(self, serviceRevisionArns):  # noqa: N803
        revision = {"taskDefinition": "arn:aws:ecs:us-east-1:111122223333:task-definition/taskapp-web:1"}
        if self.resolved is not None:
            revision["containerImages"] = self.resolved
        return {"serviceRevisions": [revision]}

    def describe_task_definition(self, taskDefinition):  # noqa: N803
        return {"taskDefinition": {"containerDefinitions": [{"name": n, "image": i} for n, i in self.task_definition]}}


class FakeRegistry:
    """Signatures per repository: {repo: [envelope bytes, ...]}, each for D."""

    def __init__(self, signatures, subject=D, url="https://bucket.s3.amazonaws.com/blob"):
        self.blobs, self.manifests, self.url = {}, {}, url
        for repo, envelopes in signatures.items():
            for n, env in enumerate(envelopes):
                blob_digest = "sha256:" + hashlib.sha256(env).hexdigest()
                self.blobs[blob_digest] = env
                manifest = {
                    "config": {"mediaType": handler.SIGNATURE_ARTIFACT},
                    "layers": [{"mediaType": handler.ENVELOPE_TYPE, "size": len(env), "digest": blob_digest}],
                    "subject": {"digest": subject},
                }
                self.manifests.setdefault(repo, {})[f"sha256:{n:064d}"] = manifest

    def get_paginator(self, name):
        registry = self

        class Paginator:
            def paginate(self, repositoryName, **_):  # noqa: N803
                details = [{"imageDigest": d, "artifactMediaType": handler.SIGNATURE_ARTIFACT} for d in registry.manifests.get(repositoryName, {})]
                details.append({"imageDigest": D, "artifactMediaType": "application/vnd.docker.container.image.v1+json"})
                return [{"imageDetails": details}]

        return Paginator()

    def batch_get_image(self, repositoryName, imageIds, **_):  # noqa: N803
        found = self.manifests.get(repositoryName, {})
        return {"images": [{"imageManifest": json.dumps(found[i["imageDigest"]])} for i in imageIds if i["imageDigest"] in found]}

    def get_download_url_for_layer(self, layerDigest, **_):  # noqa: N803
        return {"downloadUrl": f"{self.url}?{layerDigest}"}

    def open(self, url, timeout):
        return io.BytesIO(self.blobs[url.split("?", 1)[1]])


class FakeSigner:
    def __init__(self, revoked=()):
        self.revoked, self.calls = list(revoked), []

    def get_revocation_status(self, **kwargs):
        self.calls.append(kwargs)
        return {"revokedEntities": self.revoked}


def run(monkeypatch, ecs, signatures, signer=None, event=EVENT, registry=None):
    registry = registry or FakeRegistry(signatures)
    monkeypatch.setattr(handler, "ecs", ecs)
    monkeypatch.setattr(handler, "ecr", registry)
    monkeypatch.setattr(handler, "signer", signer or FakeSigner())
    monkeypatch.setattr(handler.urllib.request, "urlopen", registry.open)

    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(handler, "datetime", FrozenClock)
    return handler.handler(event, None)["hookStatus"]


def resolved(ref, digest=D, name="api"):
    return {"containerName": name, "image": ref, "imageDigest": digest}


API = [resolved(REG + "taskapp/api@" + D)]
SIGNED = {"taskapp/api": [envelope()], "taskapp/web": [envelope()]}

HOOK_CASES = [
    ("signed and verified", API, SIGNED, "SUCCEEDED"),
    ("no signature at all", API, {}, "FAILED"),
    ("only a forged signature", API, {"taskapp/api": [envelope(leaf_key=OTHER_KEY)]}, "FAILED"),
    ("a forged one and a good one", API, {"taskapp/api": [envelope(leaf_key=OTHER_KEY), envelope()]}, "SUCCEEDED"),
    ("image from Docker Hub", [resolved("docker.io/library/nginx@" + D)], SIGNED, "FAILED"),
    ("another account's registry", [resolved("999999999999.dkr.ecr.us-east-1.amazonaws.com/taskapp/api@" + D)], SIGNED, "FAILED"),
    ("not a project repository", [resolved(REG + "other/api@" + D)], {"other/api": [envelope()]}, "FAILED"),
    ("digest not resolved", [resolved(REG + "taskapp/api:latest", digest="")], SIGNED, "FAILED"),
    ("tag that ECS resolved to a signed digest", [resolved(REG + "taskapp/api:latest")], SIGNED, "FAILED"),
    ("pinned digest differs from resolved", [resolved(REG + "taskapp/api@sha256:" + "b" * 64)], SIGNED, "FAILED"),
    ("two images, both signed", API + [resolved(REG + "taskapp/web@" + D, name="web")], SIGNED, "SUCCEEDED"),
    ("two images, one unsigned", API + [resolved(REG + "taskapp/web@" + D, name="web")], {"taskapp/api": [envelope()]}, "FAILED"),
    ("no images and no task definition images", [], SIGNED, "FAILED"),
]


@pytest.mark.parametrize("case, images, signatures, expected", HOOK_CASES, ids=[c[0] for c in HOOK_CASES])
def test_hook(monkeypatch, case, images, signatures, expected):
    assert run(monkeypatch, FakeEcs(resolved=images), signatures) == expected


def test_revoked_signature_is_refused(monkeypatch):
    signer = FakeSigner(revoked=[JOB])
    assert run(monkeypatch, FakeEcs(resolved=API), SIGNED, signer) == "FAILED"
    call = signer.calls[0]
    assert call["jobArn"] == JOB and call["profileVersionArn"] == PROFILE_VERSION
    assert call["platformId"] == "Notation-OCI-SHA384-ECDSA" and len(call["certificateHashes"]) == 3


def test_revocation_service_error_fails_closed(monkeypatch):
    class Down(FakeSigner):
        def get_revocation_status(self, **kwargs):
            raise RuntimeError("ThrottlingException")

    assert run(monkeypatch, FakeEcs(resolved=API), SIGNED, Down()) == "FAILED"


def test_signature_for_another_image_in_the_repo_is_ignored(monkeypatch):
    registry = FakeRegistry(SIGNED, subject="sha256:" + "c" * 64)
    assert run(monkeypatch, FakeEcs(resolved=API), SIGNED, registry=registry) == "FAILED"


def test_envelope_that_does_not_match_its_digest(monkeypatch):
    registry = FakeRegistry(SIGNED)
    for k in registry.blobs:
        registry.blobs[k] = envelope(leaf_key=OTHER_KEY)
    assert run(monkeypatch, FakeEcs(resolved=API), SIGNED, registry=registry) == "FAILED"


def test_download_must_be_https(monkeypatch):
    registry = FakeRegistry(SIGNED, url="http://bucket.s3.amazonaws.com/blob")
    assert run(monkeypatch, FakeEcs(resolved=API), SIGNED, registry=registry) == "FAILED"


def test_wrong_lifecycle_stage(monkeypatch):
    event = dict(EVENT, lifecycleStage="POST_SCALE_UP")
    assert run(monkeypatch, FakeEcs(resolved=API), SIGNED, event=event) == "FAILED"


# Before launch: no resolved images yet, so the task definition's pins count.
TASK_DEFINITION_CASES = [
    ("pinned and signed", [("web", REG + "taskapp/web@" + D)], "SUCCEEDED"),
    ("uses a tag", [("web", REG + "taskapp/web:latest")], "FAILED"),
    ("Docker Hub image, pinned", [("web", "docker.io/library/nginx@" + D)], "FAILED"),
    ("second container unpinned", [("web", REG + "taskapp/web@" + D), ("side", REG + "taskapp/api:dev")], "FAILED"),
    ("empty task definition", [], "FAILED"),
]


@pytest.mark.parametrize("case, task_definition, expected", TASK_DEFINITION_CASES, ids=[c[0] for c in TASK_DEFINITION_CASES])
def test_task_definition_before_launch(monkeypatch, case, task_definition, expected):
    assert run(monkeypatch, FakeEcs(resolved=None, task_definition=task_definition), SIGNED) == expected


# After launch: what ECS resolved has to match what the task definition pins.
def test_resolved_digest_must_match_the_task_definition(monkeypatch):
    ecs = FakeEcs(resolved=[resolved(REG + "taskapp/api@" + D, digest="sha256:" + "c" * 64)],
                  task_definition=[("api", REG + "taskapp/api@" + D)])
    assert run(monkeypatch, ecs, SIGNED) == "FAILED"


def test_resolved_container_missing_from_the_task_definition(monkeypatch):
    ecs = FakeEcs(resolved=API + [resolved(REG + "taskapp/web@" + D, name="web")],
                  task_definition=[("api", REG + "taskapp/api@" + D)])
    assert run(monkeypatch, ecs, SIGNED) == "FAILED"


def test_an_error_in_the_check_fails_closed(monkeypatch):
    class Broken(FakeEcs):
        def describe_service_revisions(self, serviceRevisionArns):  # noqa: N803
            raise RuntimeError("AccessDenied")

    assert run(monkeypatch, Broken(), SIGNED) == "FAILED"


def test_the_pinned_root_is_aws_signers():
    real = handler.x509.load_pem_x509_certificate(
        (handler.Path(handler.__file__).parent / "aws-signer-notation-root.pem").read_bytes()
    )
    assert real.subject.rfc4514_string().startswith("CN=AWS Signer Code Signing Root CA G1")
    fingerprint = hashlib.sha256(real.public_bytes(Encoding.DER)).hexdigest()
    assert fingerprint == "90a87d0543c3f094dbff9589b6649affe2f3d6e0f308799be2258461c686473f"

