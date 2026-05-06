from database.db import engine
from database.models import metadata
from sqlalchemy import insert, select, or_, asc, desc
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
import datetime

metadata.create_all(engine)

