"""BobGuard entry point — start the governance API server."""

from __future__ import annotations

import uvicorn

from backend.config.settings import settings

if __name__ == "__main__":
    uvicorn.run(
        "backend.api.routes:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
    )
