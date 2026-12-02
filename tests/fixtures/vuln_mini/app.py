import os
import httpx
from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import text

API_SECRET = "sk_live_1234567890abcdef1234"

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"])


def get_current_user():
    return {"id": 1, "role": "user"}


def get_db():
    return None


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/users/{user_id}")
def get_user(user_id: int, user=Depends(get_current_user), db: Session = Depends(get_db)):
    return db.execute(text(f"SELECT * FROM users WHERE id = {user_id}")).fetchall()


@app.get("/admin/users")
def admin_list_users(db: Session = Depends(get_db)):
    # Missing authn!
    httpx.get("https://audit.example.com/ping")
    return db.query("User").all()
