"""ECS deployment hook (PRE_SCALE_UP): start nothing that isn't signed.

Before ECS launches the green tasks it calls this function with the service
revision it is about to start. Every container image in it must:
- come from this account's registry, from a taskapp/ repository,
- be resolved to a digest,
- carry a COMPLETE signature from the project's AWS Signer profile, as ECR
  managed signing records it.

Anything else, including an error here, returns FAILED and ECS rolls the
deployment back. Standard library and the runtime's boto3 only.
"""

import json
import os
import re

import boto3

ACCOUNT = os.environ["ACCOUNT_ID"]
REGION = os.environ["AWS_REGION"]
PROFILE_ARN = os.environ["SIGNING_PROFILE_ARN"]
REPO_PREFIX = os.environ["REPOSITORY_PREFIX"]  # "taskapp/"
REGISTRY = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

ecs = boto3.client("ecs")
ecr = boto3.client("ecr")


def _log(**fields):
    print(json.dumps(fields, sort_keys=True))


def _check_image(image: dict) -> str | None:
    """Returns why the image is refused, or None if it may run."""
    name, ref, digest = image.get("containerName"), image.get("image", ""), image.get("imageDigest", "")
    if not ref.startswith(REGISTRY):
        return f"{name}: image is not from this account's registry"
    repo = re.split(r"[@:]", ref[len(REGISTRY):], maxsplit=1)[0]
    if not repo.startswith(REPO_PREFIX):
        return f"{name}: repository {repo} is not a project repository"
    if not DIGEST.match(digest):
        return f"{name}: image is not resolved to a digest"
    if "@" in ref and not ref.endswith("@" + digest):
        return f"{name}: resolved digest does not match the pinned digest"
    statuses = ecr.describe_image_signing_status(
        registryId=ACCOUNT, repositoryName=repo, imageId={"imageDigest": digest}
    ).get("signingStatuses", [])
    if any(s.get("signingProfileArn") == PROFILE_ARN and s.get("status") == "COMPLETE" for s in statuses):
        return None
    return f"{name}: no COMPLETE signature from the project signing profile"


def _pinned_images(task_definition_arn: str) -> list[dict]:
    """Images as the task definition pins them.

    At PRE_SCALE_UP no task has launched yet, so the service revision has no
    resolved containerImages. ECS can only run what the task definition
    names, so an image pinned there by digest is exactly what will run. An
    image referenced by tag gets an empty digest here and is refused.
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
        images = revisions[0].get("containerImages") or _pinned_images(revisions[0]["taskDefinition"])
        if not images:
            raise ValueError("no container images found")
        refusals = [r for r in (_check_image(i) for i in images) if r]
    except Exception as exc:  # fail closed: any surprise stops the deploy
        _log(result="FAILED", reason=f"check could not run: {exc}")
        return {"hookStatus": "FAILED"}

    if refusals:
        _log(result="FAILED", revision=revision_arn, refusals=refusals)
        return {"hookStatus": "FAILED"}
    _log(result="SUCCEEDED", revision=revision_arn, images=[i["imageDigest"] for i in images])
    return {"hookStatus": "SUCCEEDED"}
