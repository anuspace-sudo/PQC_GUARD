import asyncio
from getpass import getpass

from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import get_settings
from app.core.database import create_database_engine
from app.services.bootstrap import bootstrap_initial_administrator


async def bootstrap(email: str, password: str) -> None:
    settings = get_settings()
    engine = create_database_engine(settings)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as session:
            await bootstrap_initial_administrator(session, email, password)
    finally:
        await engine.dispose()


def main() -> None:
    email = input("Initial administrator email: ").strip()
    password = getpass("Initial administrator password: ")
    confirmation = getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match")
    asyncio.run(bootstrap(email, password))
    print("Initial administrator created.")


if __name__ == "__main__":
    main()
