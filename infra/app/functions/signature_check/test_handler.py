"""Tests for the PRE_SCALE_UP signature check, with ECS and ECR stubbed.

Run: pytest infra/app/functions/signature_check (needs boto3; no AWS calls).
"""

import os

import pytest

os.environ.update(
    ACCOUNT_ID="111122223333",
    AWS_REGION="us-east-1",
    AWS_DEFAULT_REGION="us-east-1",
    SIGNING_PROFILE_ARN="arn:aws:signer:us-east-1:111122223333:/signing-profiles/good",
    REPOSITORY_PREFIX="taskapp/",
)

import handler  # noqa: E402

D = "sha256:" + "a" * 64
REG = "111122223333.dkr.ecr.us-east-1.amazonaws.com/"
GOOD = [{"signingProfileArn": os.environ["SIGNING_PROFILE_ARN"], "status": "COMPLETE"}]
EVENT = {"lifecycleStage": "PRE_SCALE_UP", "executionDetails": {"targetServiceRevisionArn": "arn:x"}}


class FakeEcs:
    def __init__(self, resolved=None, task_definition=()):
        self.resolved, self.task_definition = resolved, task_definition

    def describe_service_revisions(self, serviceRevisionArns):  # noqa: N803
        revision = {"taskDefinition": "arn:aws:ecs:us-east-1:111122223333:task-definition/taskapp-web:1"}
        if self.resolved is not None:
            revision["containerImages"] = self.resolved
        return {"serviceRevisions": [revision]}

    def describe_task_definition(self, taskDefinition):  # noqa: N803
        return {"taskDefinition": {"containerDefinitions": [{"name": n, "image": i} for n, i in self.task_definition]}}


class FakeEcr:
    def __init__(self, statuses_by_repo):
        self.statuses_by_repo = statuses_by_repo

    def describe_image_signing_status(self, repositoryName, **_):  # noqa: N803
        return {"signingStatuses": self.statuses_by_repo(repositoryName)}


def resolved(ref, digest=D, name="api"):
    return {"containerName": name, "image": ref, "imageDigest": digest}


def run(monkeypatch, ecs, statuses, event=EVENT):
    monkeypatch.setattr(handler, "ecs", ecs)
    monkeypatch.setattr(handler, "ecr", FakeEcr(statuses if callable(statuses) else (lambda _repo: statuses)))
    return handler.handler(event, None)["hookStatus"]


OTHER_PROFILE = [{"signingProfileArn": "arn:aws:signer:us-east-1:111122223333:/signing-profiles/evil", "status": "COMPLETE"}]
IN_PROGRESS = [{"signingProfileArn": GOOD[0]["signingProfileArn"], "status": "IN_PROGRESS"}]

# Resolved images listed on the service revision.
RESOLVED_CASES = [
    ("signed by our profile, pinned by digest", [resolved(REG + "taskapp/api@" + D)], GOOD, "SUCCEEDED"),
    ("no signature", [resolved(REG + "taskapp/api@" + D)], [], "FAILED"),
    ("signature in progress", [resolved(REG + "taskapp/api@" + D)], IN_PROGRESS, "FAILED"),
    ("signed by another profile", [resolved(REG + "taskapp/api@" + D)], OTHER_PROFILE, "FAILED"),
    ("image from Docker Hub", [resolved("docker.io/library/nginx@" + D)], GOOD, "FAILED"),
    ("another account's registry", [resolved("999999999999.dkr.ecr.us-east-1.amazonaws.com/taskapp/api@" + D)], GOOD, "FAILED"),
    ("not a project repository", [resolved(REG + "other/api@" + D)], GOOD, "FAILED"),
    ("digest not resolved", [resolved(REG + "taskapp/api:latest", digest="")], GOOD, "FAILED"),
    ("pinned digest differs from resolved", [resolved(REG + "taskapp/api@sha256:" + "b" * 64)], GOOD, "FAILED"),
    ("two images, both signed", [resolved(REG + "taskapp/api@" + D), resolved(REG + "taskapp/web@" + D, name="web")], GOOD, "SUCCEEDED"),
    ("no images and no task definition images", [], GOOD, "FAILED"),
]


@pytest.mark.parametrize("case, images, statuses, expected", RESOLVED_CASES, ids=[c[0] for c in RESOLVED_CASES])
def test_resolved_images(monkeypatch, case, images, statuses, expected):
    assert run(monkeypatch, FakeEcs(resolved=images), statuses) == expected


def test_one_of_two_images_unsigned(monkeypatch):
    images = [resolved(REG + "taskapp/api@" + D), resolved(REG + "taskapp/web@" + D, name="web")]
    statuses = lambda repo: GOOD if repo == "taskapp/api" else []  # noqa: E731
    assert run(monkeypatch, FakeEcs(resolved=images), statuses) == "FAILED"


def test_wrong_lifecycle_stage(monkeypatch):
    event = dict(EVENT, lifecycleStage="POST_SCALE_UP")
    assert run(monkeypatch, FakeEcs(resolved=[resolved(REG + "taskapp/api@" + D)]), GOOD, event) == "FAILED"


# Before launch: no resolved images yet, so the task definition's pins count.
TASK_DEFINITION_CASES = [
    ("pinned and signed", [("web", REG + "taskapp/web@" + D)], GOOD, "SUCCEEDED"),
    ("uses a tag", [("web", REG + "taskapp/web:latest")], GOOD, "FAILED"),
    ("pinned, unsigned", [("web", REG + "taskapp/web@" + D)], [], "FAILED"),
    ("Docker Hub image, pinned", [("web", "docker.io/library/nginx@" + D)], GOOD, "FAILED"),
    ("second container unpinned", [("web", REG + "taskapp/web@" + D), ("side", REG + "taskapp/api:dev")], GOOD, "FAILED"),
    ("empty task definition", [], GOOD, "FAILED"),
]


@pytest.mark.parametrize("case, task_definition, statuses, expected", TASK_DEFINITION_CASES, ids=[c[0] for c in TASK_DEFINITION_CASES])
def test_task_definition_before_launch(monkeypatch, case, task_definition, statuses, expected):
    assert run(monkeypatch, FakeEcs(resolved=None, task_definition=task_definition), statuses) == expected


def test_an_error_in_the_check_fails_closed(monkeypatch):
    class Broken(FakeEcs):
        def describe_service_revisions(self, serviceRevisionArns):  # noqa: N803
            raise RuntimeError("AccessDenied")

    assert run(monkeypatch, Broken(), GOOD) == "FAILED"
