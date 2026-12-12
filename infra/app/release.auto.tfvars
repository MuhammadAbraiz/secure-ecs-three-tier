# The images that run. Change these in a PR: the plan shows the new task
# definitions, and the deploy's signature check refuses any digest that ECR
# has not signed with the project's signing profile.
# Built from commit 67d6ebf (images workflow), both signing status COMPLETE.
api_image_digest = "sha256:febd6ef6272a45142ca433e39a6fb5fa862ba9d3de52e1bbab2554735ba371a4"
web_image_digest = "sha256:b1731e6f97e4a5e8175b3568c215ad1421c89544154f3b2c3ad028c37a8ed7da"

# Images must carry a COMPLETE signature from this profile to start.
signing_profile_name = "taskapp_images_d94f304e5008acac0218ba09c7"
