# The images that run. Change these in a PR: the plan shows the new task
# definitions, and the deploy's signature check refuses any digest whose
# Notation signature from the project's signing profile doesn't verify.
# Built from commit ac7ea4c (images workflow). Both signatures verified with the hook's own check.
api_image_digest = "sha256:82b2d7546c3bc3d23a63a60b21c70baa40b83d347824f59f4a4796826bf45053"
web_image_digest = "sha256:b7e39fecba6d98408e59832f36cbb96deb8bdbd42f69d732babb0f73362b535b"
