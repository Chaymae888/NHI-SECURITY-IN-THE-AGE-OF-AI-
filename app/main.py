from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.bootstrap import bootstrap
from app.dashboard import router as dashboard_router
from app.risks import router as risks_router
from app.scenarios import router as scenarios_router
from app.security_api import router as security_router
from app.tools import router as tools_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    bootstrap()
    yield


app = FastAPI(title="NHI Security Demo", lifespan=lifespan)
app.include_router(security_router)
app.include_router(tools_router)
app.include_router(risks_router)
app.include_router(scenarios_router)
app.include_router(dashboard_router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
