from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
socketio = SocketIO(async_mode="threading", manage_session=False)
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=[])
