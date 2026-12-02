from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session

app = FastAPI()


def get_db():
    return None


@app.get("/orders")
def list_orders(db: Session = Depends(get_db)):
    return db.query("Order").all()


@app.post("/orders")
def create_order(db: Session = Depends(get_db)):
    db.add("Order")
    return {"created": True}
