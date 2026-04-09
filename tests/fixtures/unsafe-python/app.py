import hashlib
import pickle
import random
import subprocess

import requests
import yaml
from flask import Flask, redirect, request

app = Flask(__name__)
app.debug = True


@app.route("/internal/debug")
def debug():
    return "ok"


@app.route("/account")
def account():
    record = Account.query.filter_by(id=request.args["account_id"]).first()
    return record.to_json()


@app.route("/upload", methods=["POST"])
def upload():
    payload = pickle.loads(request.data)
    return str(payload)


@app.route("/webhook", methods=["POST"])
def webhook():
    payload = yaml.load(request.data, Loader=yaml.Loader)
    return str(payload)


@app.route("/reset")
def reset():
    token = str(random.random())
    return token


def hash_password(value):
    return hashlib.md5(value.encode()).hexdigest()


def trigger():
    cmd = request.args.get("cmd")
    subprocess.run(cmd, shell=True)
    requests.get("https://api.example.com/notify")
    try:
        dangerous()
    except Exception:
        pass
    return redirect(f"/home?sessionid={cmd}")
