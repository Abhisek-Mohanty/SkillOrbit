from fastapi import Depends, Request, APIRouter
from fastapi.responses import RedirectResponse
from fastapi.encoders import jsonable_encoder
from authlib.integrations.starlette_client import OAuth, OAuthError
from urllib.parse import urlencode
import json

from app.core import config
from app.api.dependencies.database import get_repository
from app.db.repositories.authentication import AuthenticationRepository
from app.db.errors import UnauthorizedAccess
from app.services import jwt

router = APIRouter()

oauth = OAuth()
oauth.register(
    name="google",
    client_id=config.AUTH_GOOGLE_ID,
    client_secret=config.AUTH_GOOGLE_SECRET,
    authorize_url="https://accounts.google.com/o/oauth2/auth",
    authorize_params={"scope": "openid email profile"},
    access_token_url="https://oauth2.googleapis.com/token",
    client_kwargs={"scope": "openid email profile"},
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration"
)


@router.get("/auth/google")
async def auth_google(request: Request):
    redirect_uri = (
        str(request.url_for("google_callback"))
        if config.BASE_URL == "/"
        else f"{config.BASE_URL.rstrip('/')}/auth/google/callback"
    )
    return await oauth.google.authorize_redirect(request, redirect_uri=redirect_uri)


@router.get("/auth/google/callback")
async def google_callback(
    request: Request,
    authentication_repo: AuthenticationRepository = Depends(get_repository(AuthenticationRepository)),
):
    try:
        token = await oauth.google.authorize_access_token(request)
    except OAuthError:
        raise UnauthorizedAccess(401, "Google authentication failed")

    user_info = token.get("userinfo")
    if not user_info:
        raise UnauthorizedAccess(401, "Google ID token not found")
    if not user_info.get("email_verified"):
        raise UnauthorizedAccess(401, "Google email is not verified")

    sub = user_info.get("sub")
    if not sub:
        raise UnauthorizedAccess(401, "Google user ID not found")

    oUser = await authentication_repo.get_user_by_sub(sub=str(sub), payload=user_info)
    if not oUser:
        raise UnauthorizedAccess(403, "Unauthorized Access")

    access_token = jwt.create_access_token_for_user(oUser, str(config.SECRET_KEY))
    oUser = jsonable_encoder(oUser)
    frontend_url = config.REDIRECT_URL.rstrip("/")
    params = urlencode({
        "token": access_token,
        "profile": json.dumps({
            "name": oUser.get("fullName", ""),
            "email": oUser.get("emailId", ""),
            "picture": oUser.get("profilePic", ""),
        }),
    })
    return RedirectResponse(url=f"{frontend_url}/auth/callback#{params}")
