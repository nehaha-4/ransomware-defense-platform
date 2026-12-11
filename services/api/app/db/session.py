"""Synchronous SQLAlchemy engine factory for the system of record."""

from __future__ import annotations

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from rdp_common.settings import AppConfig


def create_db_engine(config: AppConfig, *, echo: bool = False) -> Engine:
    return create_engine(config.database_url, echo=echo, future=True)


def session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
