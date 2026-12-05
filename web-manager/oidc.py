"""Single sign-on through an OpenID Connect provider (Authentik, Keycloak, ...).

Configured with environment variables, read once at start-up. SSO is on when
both OIDC_ISSUER and OIDC_CLIENT_ID are set.
"""
import os
from dataclasses import dataclass

from authlib.integrations.flask_client import OAuth

ROLES = ('admin', 'viewer')


def _split(value: str) -> frozenset:
    return frozenset(v.strip() for v in value.split(',') if v.strip())


def _flag(name: str) -> bool:
    return os.getenv(name, '').strip().lower() in ('1', 'true', 'yes', 'on')


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str
    provider_name: str
    scopes: str
    username_claim: str
    groups_claim: str
    admin_groups: frozenset
    viewer_groups: frozenset
    default_role: str
    redirect_uri: str
    link_local_users: bool
    disable_password_login: bool

    @property
    def enabled(self) -> bool:
        return bool(self.issuer and self.client_id)

    @property
    def metadata_url(self) -> str:
        return self.issuer.rstrip('/') + '/.well-known/openid-configuration'

    @property
    def maps_groups(self) -> bool:
        return bool(self.admin_groups or self.viewer_groups)

    def role_for(self, groups) -> str | None:
        """Role given by the provider's groups; None when the user is not allowed in.

        Without any group list configured, everyone the provider lets through
        gets the default role.
        """
        if not self.maps_groups:
            return self.default_role
        groups = set(groups or ())
        if groups & self.admin_groups:
            return 'admin'
        if groups & self.viewer_groups:
            return 'viewer'
        return None


def load_config() -> OidcConfig:
    default_role = os.getenv('OIDC_DEFAULT_ROLE', 'viewer').strip().lower()
    if default_role not in ROLES:
        raise ValueError(f'OIDC_DEFAULT_ROLE must be one of {", ".join(ROLES)}')
    return OidcConfig(
        issuer=os.getenv('OIDC_ISSUER', '').strip(),
        client_id=os.getenv('OIDC_CLIENT_ID', '').strip(),
        client_secret=os.getenv('OIDC_CLIENT_SECRET', '').strip(),
        provider_name=os.getenv('OIDC_PROVIDER_NAME', '').strip() or 'SSO',
        scopes=os.getenv('OIDC_SCOPES', '').strip() or 'openid profile email',
        username_claim=os.getenv('OIDC_USERNAME_CLAIM', '').strip() or 'preferred_username',
        groups_claim=os.getenv('OIDC_GROUPS_CLAIM', '').strip() or 'groups',
        admin_groups=_split(os.getenv('OIDC_ADMIN_GROUPS', '')),
        viewer_groups=_split(os.getenv('OIDC_VIEWER_GROUPS', '')),
        default_role=default_role,
        redirect_uri=os.getenv('OIDC_REDIRECT_URI', '').strip(),
        link_local_users=_flag('OIDC_LINK_LOCAL_USERS'),
        disable_password_login=_flag('OIDC_DISABLE_PASSWORD_LOGIN'),
    )


config = load_config()
oauth = OAuth()


def init_app(app) -> None:
    oauth.init_app(app)
    if config.enabled:
        register_client()


def register_client() -> None:
    if oauth.create_client('oidc') is None:
        oauth.register(
            'oidc',
            client_id=config.client_id,
            client_secret=config.client_secret or None,
            server_metadata_url=config.metadata_url,
            # PKCE on top of the client secret; also lets public clients work.
            client_kwargs={'scope': config.scopes, 'code_challenge_method': 'S256'},
        )


def authorize_redirect(redirect_uri: str):
    """Send the browser to the provider. State, nonce and PKCE verifier go in the session."""
    return oauth.oidc.authorize_redirect(redirect_uri)


def fetch_claims() -> dict:
    """On the callback: check the state, trade the code and return the user's claims.

    The ID token is checked by Authlib (signature against the provider's
    keys, issuer, audience, expiry and nonce). Claims missing from it, such
    as groups on some providers, are completed from the userinfo endpoint.
    """
    token = oauth.oidc.authorize_access_token()
    claims = dict(token.get('userinfo') or {})
    if not claims.get('sub'):
        raise ValueError('the provider returned no ID token')
    wanted = (config.username_claim, config.groups_claim if config.maps_groups else None)
    if any(c and c not in claims for c in wanted):
        try:
            extra = oauth.oidc.userinfo(token=token)
        except Exception:
            extra = {}
        # Never let userinfo speak for another subject.
        if extra.get('sub') == claims['sub']:
            claims = {**extra, **claims}
    claims.setdefault('iss', config.issuer)
    return claims
