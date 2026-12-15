# The images that run. Change these in a PR: the plan shows the new task
# definitions, and the deploy's signature check refuses any digest whose
# Notation signature from the project's signing profile doesn't verify.
# api built from commit 65f0117, web from ac7ea4c (images workflow). Both signatures verified with the hook's own check.
api_image_digest = "sha256:988ab4e5ef728ead77547bdff31a6dcff7979c823b4c24f4de563d4c226a2971"
web_image_digest = "sha256:b7e39fecba6d98408e59832f36cbb96deb8bdbd42f69d732babb0f73362b535b"
