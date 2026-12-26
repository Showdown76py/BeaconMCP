from pathlib import Path

from starlette.requests import Request
from starlette.responses import FileResponse, Response

_ASSETS = Path(__file__).parents[1] / "assets"
_PUBLIC = {
    "favicon.svg", "favicon-16.png", "favicon-32.png", "apple-touch-icon.png",
    "mark.svg", "mark-light.svg", "mark-dark.svg",
    "wordmark-light.svg", "wordmark-dark.svg", "wordmark-mono.svg",
}


async def brand_asset(request: Request) -> Response:
    name = request.path_params["name"]
    if name not in _PUBLIC:
        return Response(status_code=404)
    return FileResponse(
        _ASSETS / name,
        media_type="image/svg+xml" if name.endswith(".svg") else "image/png",
        headers={
            "Cache-Control": "public, no-cache",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Content-Type-Options": "nosniff",
        },
    )
