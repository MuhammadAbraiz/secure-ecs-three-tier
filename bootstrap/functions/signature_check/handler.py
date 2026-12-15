"""ECS deployment hook (PRE_SCALE_UP): start nothing that isn't signed.

Before ECS scales up a new service revision it calls this function. Every
container image in the revision must:
- come from this account's registry, from a taskapp/ repository,
- be pinned to a digest in the task definition (a resolved tag is refused),
- have a Notation signature that verifies here, not just a status flag:
  the JWS signature checks out against its certificate chain; each
  certificate is issued by the next, valid when the image was signed, and
  has the CA flag, key usage and path length its place in the chain needs;
  the chain ends at the AWS Signer root pinned in this package; the
  signature carries an expiry that hasn't passed; it names exactly this
  digest; it was made with the project's signing profile; and AWS Signer
  says neither the profile, the signing job nor any certificate is revoked.

Anything else, including an error here, returns FAILED and ECS rolls the
deployment back.

The function lives in the bootstrap, which only I apply. The pipeline that
deploys the app can't change it.
"""

import base64
import hashlib
import json
import os
import re
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import boto3
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding

ACCOUNT = os.environ["ACCOUNT_ID"]
REGION = os.environ["AWS_REGION"]
PROFILE_ARN = os.environ["SIGNING_PROFILE_ARN"]
REPO_PREFIX = os.environ["REPOSITORY_PREFIX"]  # "taskapp/"
REGISTRY = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

PLATFORM_ID = "Notation-OCI-SHA384-ECDSA"
SIGNATURE_ARTIFACT = "application/vnd.cncf.notary.signature"
ENVELOPE_TYPE = "application/jose+json"
PAYLOAD_TYPE = "application/vnd.cncf.notary.payload.v1+json"
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_CHAIN = 5  # AWS Signer's chain is 4: leaf, regional CA, intermediate, root.

# Critical certificate extensions this verifier checks. A certificate that
# marks anything else critical is refused, as RFC 5280 requires.
KNOWN_CRITICAL_EXTENSIONS = {
    x509.ExtensionOID.BASIC_CONSTRAINTS,
    x509.ExtensionOID.KEY_USAGE,
    x509.ExtensionOID.EXTENDED_KEY_USAGE,
}

# Protected header fields this verifier understands. A signature that marks
# anything else as critical is refused, as the Notary Project spec requires.
KNOWN_CRITICAL = {
    "io.cncf.notary.signingScheme",
    "io.cncf.notary.expiry",
    "io.cncf.notary.authenticSigningTime",
    "io.cncf.notary.verificationPlugin",
    "com.amazonaws.signer.signingProfileVersion",
    "com.amazonaws.signer.signingJob",
}

# AWS Signer's Notation root CA, as AWS publishes it
# (https://d2hvyiie56hcat.cloudfront.net/aws-signer-notation-root.cert).
TRUSTED_ROOT = x509.load_pem_x509_certificate(
    (Path(__file__).parent / "aws-signer-notation-root.pem").read_bytes()
)

ecs = boto3.client("ecs")
ecr = boto3.client("ecr")
signer = boto3.client("signer")


class Refused(Exception):
    """The image may not run; the message says why."""


def _log(**fields):
    print(json.dumps(fields, sort_keys=True))


def _b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _time(value: str) -> datetime:
    """Notation timestamps carry nanoseconds; Python keeps microseconds."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z", value or "")
    if not match:
        raise Refused(f"bad timestamp {value!r}")
    fraction = (match.group(2) or "0")[:6].ljust(6, "0")
    return datetime.fromisoformat(f"{match.group(1)}.{fraction}+00:00")


def _extension(cert: x509.Certificate, kind):
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound as exc:
        raise Refused(f"certificate has no {kind.__name__} extension") from exc


def _check_chain(chain: list[x509.Certificate], signed_at: datetime) -> None:
    """Path validation for a Notation chain: leaf first, pinned root last.

    For every certificate: issued and signed by the next one (the root by
    itself), valid at the signing time, the right CA flag, the key usage its
    role needs, no critical extension this code doesn't understand, and,
    for CAs, a path length that allows the certificates below it and no
    purpose limit that leaves out code signing. This covers the shape of an
    AWS Signer chain; it is not a general X.509 path validator.
    """
    if not 2 <= len(chain) <= MAX_CHAIN:
        raise Refused("certificate chain has the wrong length")
    root = chain[-1]
    if root.public_bytes(Encoding.DER) != TRUSTED_ROOT.public_bytes(Encoding.DER):
        raise Refused("chain does not end at the AWS Signer root")
    for i, cert in enumerate(chain):
        issuer = chain[i + 1] if i + 1 < len(chain) else root
        try:
            cert.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise Refused(f"certificate {i} is not issued by the next one") from exc
        if not cert.not_valid_before_utc <= signed_at <= cert.not_valid_after_utc:
            raise Refused(f"certificate {i} was not valid when the image was signed")
        unknown = {e.oid for e in cert.extensions if e.critical} - KNOWN_CRITICAL_EXTENSIONS
        if unknown:
            raise Refused(f"certificate {i} has a critical extension this check doesn't understand")
        constraints = _extension(cert, x509.BasicConstraints)
        usage = _extension(cert, x509.KeyUsage)
        if i == 0:
            if constraints.ca:
                raise Refused("leaf certificate is marked as a CA")
            if not usage.digital_signature or usage.key_cert_sign:
                raise Refused("leaf key usage is not for signing")
        else:
            if not constraints.ca:
                raise Refused(f"certificate {i} is not a CA")
            if not usage.key_cert_sign:
                raise Refused(f"certificate {i} may not sign certificates")
            # A CA may limit what the certificates under it are for. If it
            # does, code signing has to be one of them.
            try:
                purposes = set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            except x509.ExtensionNotFound:
                purposes = None
            allowed = {x509.ExtendedKeyUsageOID.CODE_SIGNING, x509.ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE}
            if purposes is not None and not purposes & allowed:
                raise Refused(f"certificate {i} is limited to other purposes")
            # i - 1 CA certificates sit between this one and the leaf.
            if constraints.path_length is not None and i - 1 > constraints.path_length:
                raise Refused(f"certificate {i} path length does not allow this chain")
    if set(_extension(chain[0], x509.ExtendedKeyUsage)) != {x509.ExtendedKeyUsageOID.CODE_SIGNING}:
        raise Refused("leaf certificate is not for code signing only")
    if not isinstance(chain[0].public_key(), ec.EllipticCurvePublicKey):
        raise Refused("leaf key is not ECDSA")


def verify_envelope(envelope: bytes, digest: str, now: datetime) -> dict:
    """Checks a Notation JWS envelope offline. Returns what the revocation
    check needs; raises Refused on anything wrong."""
    jws = json.loads(envelope)
    header = json.loads(_b64url(jws["protected"]))
    payload = json.loads(_b64url(jws["payload"]))

    if header.get("alg") != "ES384":
        raise Refused(f"unexpected algorithm {header.get('alg')}")
    if header.get("cty") != PAYLOAD_TYPE:
        raise Refused("unexpected payload type")
    if header.get("io.cncf.notary.signingScheme") != "notary.x509.signingAuthority":
        raise Refused("unexpected signing scheme")
    critical = set(header.get("crit") or [])
    if critical - KNOWN_CRITICAL or not critical >= {"io.cncf.notary.signingScheme"}:
        raise Refused("unknown or missing critical header fields")
    if any(name not in header for name in critical):
        raise Refused("a critical header field is missing")

    profile_version = header.get("com.amazonaws.signer.signingProfileVersion", "")
    if not profile_version.startswith(PROFILE_ARN + "/"):
        raise Refused("signed with a different signing profile")
    job = header.get("com.amazonaws.signer.signingJob", "")
    if not job.startswith(f"arn:aws:signer:{REGION}:{ACCOUNT}:/signing-jobs/"):
        raise Refused("signing job is not from this account")

    signed_at = _time(header.get("io.cncf.notary.authenticSigningTime"))
    # AWS Signer always sets an expiry. A signature without one is refused
    # rather than treated as valid forever.
    if "io.cncf.notary.expiry" not in header:
        raise Refused("signature has no expiry")
    if _time(header["io.cncf.notary.expiry"]) <= now:
        raise Refused("signature has expired")
    if signed_at > now:
        raise Refused("signing time is in the future")

    if (payload.get("targetArtifact") or {}).get("digest") != digest:
        raise Refused("signature is for a different image")

    chain = [x509.load_der_x509_certificate(base64.b64decode(c)) for c in jws["header"]["x5c"]]
    _check_chain(chain, signed_at)

    raw = _b64url(jws["signature"])
    if len(raw) != 96:
        raise Refused("malformed ES384 signature")
    der = encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))
    try:
        chain[0].public_key().verify(der, f"{jws['protected']}.{jws['payload']}".encode(), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as exc:
        raise Refused("signature does not verify") from exc

    return {"profile_version": profile_version, "job": job, "signed_at": signed_at, "chain": chain}


def certificate_hashes(chain: list[x509.Certificate]) -> list[str]:
    """GetRevocationStatus identifies each certificate by the SHA-384 of its
    TBS bytes followed by its issuer's; the root is its own issuer."""
    tbs = [hashlib.sha384(c.tbs_certificate_bytes).hexdigest() for c in chain]
    return [tbs[i] + tbs[min(i + 1, len(tbs) - 1)] for i in range(len(tbs))]


def _check_revocation(found: dict) -> None:
    revoked = signer.get_revocation_status(
        signatureTimestamp=found["signed_at"],
        platformId=PLATFORM_ID,
        profileVersionArn=found["profile_version"],
        jobArn=found["job"],
        certificateHashes=certificate_hashes(found["chain"]),
    ).get("revokedEntities", [])
    if revoked:
        raise Refused(f"revoked: {', '.join(revoked)}")


def _download(repo: str, layer: dict) -> bytes:
    if layer.get("mediaType") != ENVELOPE_TYPE or layer.get("size", 0) > MAX_ENVELOPE_BYTES:
        raise Refused("unexpected signature envelope")
    url = ecr.get_download_url_for_layer(registryId=ACCOUNT, repositoryName=repo, layerDigest=layer["digest"])[
        "downloadUrl"
    ]
    if not url.startswith("https://"):
        raise Refused("signature download is not over HTTPS")
    with urllib.request.urlopen(url, timeout=10) as response:  # https checked above
        blob = response.read(MAX_ENVELOPE_BYTES + 1)
    if "sha256:" + hashlib.sha256(blob).hexdigest() != layer["digest"]:
        raise Refused("signature envelope does not match its digest")
    return blob


def _signature_layers(repo: str, digest: str) -> list[dict]:
    """The envelope layers of every Notation signature whose subject is this image."""
    manifests = []
    for page in ecr.get_paginator("describe_images").paginate(registryId=ACCOUNT, repositoryName=repo):
        manifests += [
            {"imageDigest": d["imageDigest"]}
            for d in page["imageDetails"]
            if d.get("artifactMediaType") == SIGNATURE_ARTIFACT
        ]
    layers = []
    for i in range(0, len(manifests), 100):
        images = ecr.batch_get_image(
            registryId=ACCOUNT,
            repositoryName=repo,
            imageIds=manifests[i : i + 100],
            acceptedMediaTypes=["application/vnd.oci.image.manifest.v1+json"],
        )["images"]
        for image in images:
            manifest = json.loads(image["imageManifest"])
            if (manifest.get("subject") or {}).get("digest") == digest:
                layers += manifest.get("layers", [])[:1]
    return layers


def _check_image(image: dict, now: datetime) -> str | None:
    """Returns why the image is refused, or None if it may run."""
    name, ref, digest = image.get("containerName"), image.get("image", ""), image.get("imageDigest", "")
    if not ref.startswith(REGISTRY):
        return f"{name}: image is not from this account's registry"
    repo = re.split(r"[@:]", ref[len(REGISTRY) :], maxsplit=1)[0]
    if not repo.startswith(REPO_PREFIX):
        return f"{name}: repository {repo} is not a project repository"
    if not DIGEST.match(digest):
        return f"{name}: image is not resolved to a digest"
    # The task definition must pin the digest itself. A tag is refused even
    # if it points at a signed image today: it could point elsewhere later.
    if "@" not in ref:
        return f"{name}: image is referenced by tag, not pinned to a digest"
    if not ref.endswith("@" + digest):
        return f"{name}: resolved digest does not match the pinned digest"

    reasons = []
    for layer in _signature_layers(repo, digest):
        try:
            found = verify_envelope(_download(repo, layer), digest, now)
            _check_revocation(found)
            return None
        except Refused as exc:
            reasons.append(str(exc))
    if not reasons:
        return f"{name}: no signature found for {digest}"
    return f"{name}: no signature verified ({'; '.join(reasons)})"


def _pinned_images(task_definition_arn: str) -> list[dict]:
    """Images as the task definition pins them, read every time.

    ECS can only run what the task definition names, so an image pinned
    there by digest is exactly what will run. An image referenced by tag
    gets an empty digest here and is refused.
    """
    containers = ecs.describe_task_definition(taskDefinition=task_definition_arn)["taskDefinition"][
        "containerDefinitions"
    ]
    images = []
    for c in containers:
        ref = c.get("image", "")
        digest = ref.rsplit("@", 1)[1] if "@" in ref else ""
        images.append({"containerName": c.get("name"), "image": ref, "imageDigest": digest})
    return images


def handler(event, context):
    try:
        if event.get("lifecycleStage") != "PRE_SCALE_UP":
            raise ValueError(f"unexpected stage {event.get('lifecycleStage')}")
        revision_arn = event["executionDetails"]["targetServiceRevisionArn"]
        revisions = ecs.describe_service_revisions(serviceRevisionArns=[revision_arn])["serviceRevisions"]
        if len(revisions) != 1:
            raise ValueError("service revision not found")
        images = _pinned_images(revisions[0]["taskDefinition"])
        if not images:
            raise ValueError("no container images found")
        now = datetime.now(UTC)
        refusals = [r for r in (_check_image(i, now) for i in images) if r]
        # Once tasks have launched, ECS also reports what it resolved. Each
        # of those has to be the digest the task definition pins.
        pinned = {i["containerName"]: i["imageDigest"] for i in images}
        refusals += [
            f"{c.get('containerName')}: ECS resolved {c.get('imageDigest') or 'no digest'}, not the pinned digest"
            for c in revisions[0].get("containerImages") or []
            if c.get("imageDigest") != pinned.get(c.get("containerName"))
        ]
    except Exception as exc:  # fail closed: any surprise stops the deploy
        _log(result="FAILED", reason=f"check could not run: {exc}")
        return {"hookStatus": "FAILED"}

    if refusals:
        _log(result="FAILED", revision=revision_arn, refusals=refusals)
        return {"hookStatus": "FAILED"}
    _log(result="SUCCEEDED", revision=revision_arn, images=[i["imageDigest"] for i in images])
    return {"hookStatus": "SUCCEEDED"}
