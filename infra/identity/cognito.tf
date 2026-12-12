# The user directory. Essentials tier: free up to 10,000 monthly active
# users and includes managed login. Threat protection needs the Plus tier,
# which has no free tier, so it is left off and noted in the README.
resource "aws_cognito_user_pool" "main" {
  name                = "${var.project}-users"
  user_pool_tier      = "ESSENTIALS"
  deletion_protection = "ACTIVE"

  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]

  username_configuration {
    case_sensitive = false
  }

  # No self sign-up: I create the accounts. A public demo with open sign-up
  # would be a free spam and email-sending endpoint.
  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length                   = 14
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    password_history_size            = 5
    temporary_password_validity_days = 3
  }

  # Every user needs an authenticator app (TOTP). No SMS: it costs money and
  # SIM swapping makes it the weakest second factor.
  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = true
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }

  # A changed email stays unverified, and can't be used to sign in, until
  # the user proves they own it.
  user_attribute_update_settings {
    attributes_require_verification_before_update = ["email"]
  }

  email_configuration {
    email_sending_account = "COGNITO_DEFAULT"
  }
}

# Hosted sign-in on an Amazon Cognito prefix domain. The prefix is derived
# from the account ID so it is unique without revealing it.
resource "aws_cognito_user_pool_domain" "main" {
  domain                = "${var.project}-${substr(sha256(data.aws_caller_identity.current.account_id), 0, 10)}"
  user_pool_id          = aws_cognito_user_pool.main.id
  managed_login_version = 2
}

# The React app: a public client, so no secret. Authorization code flow
# only; the app sends a PKCE challenge (app/web/src/auth.js).
resource "aws_cognito_user_pool_client" "web" {
  name         = "${var.project}-web"
  user_pool_id = aws_cognito_user_pool.main.id

  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["https://${local.app_fqdn}/"]
  logout_urls                          = ["https://${local.app_fqdn}/"]

  # Sign-in happens only on the hosted pages. The API-based flows (SRP,
  # password) stay off, so this client can't be used to guess passwords
  # against the Cognito API directly.
  explicit_auth_flows = ["ALLOW_REFRESH_TOKEN_AUTH"]

  # Short-lived tokens. The app keeps tokens in memory and never uses the
  # refresh token, so it gets the minimum lifetime (60 minutes).
  access_token_validity  = 60
  id_token_validity      = 60
  refresh_token_validity = 60
  auth_session_validity  = 3
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "minutes"
  }

  enable_token_revocation       = true
  prevent_user_existence_errors = "ENABLED"
  read_attributes               = ["email", "email_verified"]
  write_attributes              = []
}

# Managed login (version 2) needs a style for each app client. Cognito's
# default style; the visual editor can change it later.
resource "aws_cognito_managed_login_branding" "web" {
  user_pool_id                = aws_cognito_user_pool.main.id
  client_id                   = aws_cognito_user_pool_client.web.id
  use_cognito_provided_values = true
}
