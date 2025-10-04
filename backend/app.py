#!/usr/bin/env python3
import os
import sys

from flask import Flask, Response, render_template
from flask_socketio import SocketIO, emit
from werkzeug.exceptions import abort

app = Flask(__name__, template_folder='../frontend/templates')
socketio = SocketIO(app, cors_allowed_origins="*")

# Home Page
@app.route('/')
def index() -> Response:
    return render_template('index.html')


if __name__ == '__main__':
    socketio.run(app)
