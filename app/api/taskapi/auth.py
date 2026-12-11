"""Checks Cognito access tokens.

Every request must carry `Authorization: Bearer <access token>`. The token is
accepted only if:
- it is signed with RS256 by a key published in the user pool's JWKS
- `iss` is this user pool, `token_use` is "access", `client_id` is our app client
- it has not expired
"""

from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request, status

REQUIRED_CLAIMS = ["exp", "iat", "iss", "sub", "token_use", "client_id"]


@dataclass(frozen=True)
class User:
    sub: str


class TokenVerifier:
    def __init__(self, issuer: str, client_id: str, jwks_client: jwt.PyJWKClient | None = None):
        self.issuer = issuer
        self.client_id = client_id
        # Keys are cached; an unknown kid triggers one refetch, not one per request.
        self.jwks = jwks_client or jwt.PyJWKClient(
            f"{issuer}/.well-known/jwks.json", cache_keys=True, lifespan=3600, timeout=5
        )

    def verify(self, token: str) -> User:
        try:
            key = self.jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key=key.key,
                # Never let the token choose its own algorithm ("none", HS256 with
                # the public key as secret).
                algorithms=["RS256"],
                issuer=self.issuer,
                options={"require": REQUIRED_CLAIMS},
                leeway=30,
            )
        except jwt.PyJWTError as exc:
            raise _unauthorized() from exc
        # Cognito access tokens carry client_id instead of aud.
        if claims["token_use"] != "access" or claims["client_id"] != self.client_id:
            raise _unauthorized()
        return User(sub=claims["sub"])


def _unauthorized() -> HTTPException:
    # Same answer for every failure, so a caller learns nothing about why.
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="invalid or missing token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def current_user(request: Request) -> User:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise _unauthorized()
    verifier: TokenVerifier = request.app.state.verifier
    return verifier.verify(token)


CurrentUser = Depends(current_user)
