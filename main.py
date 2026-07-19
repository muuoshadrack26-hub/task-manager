from contextlib import asynccontextmanager
from types import new_class
from typing import Annotated
from urllib.request import HTTPPasswordMgr

from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import table, create_engine
from sqlmodel import SQLModel, Field, Session, select
from pydantic import BaseModel
from passlib.context import CryptContext
from datetime import datetime, timezone, timedelta
from jose import jwt,JWTError



class User(SQLModel,table=True):
    user_id:int | None=Field(default=None,primary_key=True)
    username:str
    email:str
    hashed_password:str
class CreateUser(BaseModel):
    username:str
    password:str
    email:str
class UpdateUser(BaseModel):
    username:str
    password:str
    email:str

class Task(SQLModel,table=True):
    task_id:int | None=Field(default=None,primary_key=True)
    title:str
    description:str
    owner_id:int

class CreateTask(BaseModel):
    title:str
    description:str
class UpdateTask(BaseModel):
    title:str
    description:str

db_file="taskmanager.db"
engine=create_engine(f"sqlite:///{db_file}")
SECRET_KEY="52a311bb59eb66e16a44bd988bfa529391ef87a68a37c90a224f73fea3519177"
ALGORITHM="HS256"
oauth2_scheme=OAuth2PasswordBearer(tokenUrl="login")
pwd_context=CryptContext(
    schemes=["argon2"],
    deprecated="auto"
)

def create_tables():
    SQLModel.metadata.create_all(engine)

def get_session():
    with Session(engine) as session:
        yield session

@asynccontextmanager
async def lifespan(app:FastAPI):
    create_tables()
    yield


app=FastAPI(lifespan=lifespan)
SessionDep=Annotated[Session,Depends(get_session)]

def get_access_token(data:dict):
    token=data.copy()
    expire=datetime.now(timezone.utc) + timedelta(minutes=15)

    token.update({"exp":expire})

    encoded_jwt=jwt.encode(token,SECRET_KEY,algorithm=ALGORITHM)
    return encoded_jwt

def get_current_user(session:SessionDep,token:str=Depends(oauth2_scheme)):
    try:
        payload=jwt.decode(token,SECRET_KEY,algorithms=[ALGORITHM])
        username=payload.get("sub")
    except JWTError:
        raise  HTTPException(status_code=404,detail="not found")

    user=session.exec(select(User).where(User.username==username)).first()
    if user is None:
        raise  HTTPException(status_code=404,detail="not found")
    
    return user


@app.post("/users")
async def create_user(session:SessionDep,new_user:CreateUser):
    hashed=pwd_context.hash(new_user.password)
    user_new=User(
        username=new_user.username,
        hashed_password=hashed,
        email=new_user.email
    )
    session.add(user_new)
    session.commit()
    session.refresh(user_new)

    return {"new_user":user_new}

@app.get("/user")
async def get_user(session:SessionDep,current_user:User=Depends(get_current_user)):
   return current_user


@app.put("/users")
async def update_user (user_id:int,updated:UpdateUser,session:SessionDep,current_user:User=Depends(get_current_user)):
    updated_user=session.get(User,current_user.user_id)
    updated_user.username=updated.username
    updated_user.hashed_password=pwd_context.hash(updated.password)
    updated_user.email=updated.email

    session.commit()
    session.refresh(updated_user)

    return updated_user
@app.delete("/user")
async def delete_user(user_id:int,session:SessionDep,current_user:User=Depends(get_current_user)):
    user=session.get(User,current_user.user_id)

    session.delete(user)
    session.commit()

    return {"user":"deleted"}

@app.post("/login")
async def login(session:SessionDep,form_data:OAuth2PasswordRequestForm=Depends()):
    user=session.exec(select(User).where(User.username==form_data.username)).first()
    if user is None:
        raise HTTPException(status_code=404,detail="not found")
    verif=pwd_context.verify(form_data.password,user.hashed_password)

    if not verif:
        raise HTTPException(status_code=401,detail="unauthorized")
    access_token=get_access_token(data={"sub":user.username})
    
    return {"access_token":access_token,
            "token_type":"bearer"}

#---------------------------task--------------------------
@app.post("/tasks")
async def create_task(task_create:CreateTask,session:SessionDep,current_user:User=Depends(get_current_user)):
    user=session.get(User,current_user.user_id)
    if not user:
        raise HTTPException(status_code=404,detail="user not found")
    new_task=Task(
        title=task_create.title,
        description=task_create.description,
        owner_id=user.user_id
    )
    session.add(new_task)
    session.commit()
    session.refresh(new_task)

    return new_task

@app.get("/task")
async def get_task(session:SessionDep,current_user:User=Depends(get_current_user)):
    task=session.exec(select(User).where(Task.owner_id==current_user.user_id)).all()

    if task is None:
        raise HTTPException(status_code=404)

    return task

@app.put("/task")
async def update_task(task_id:int,task_update:UpdateTask,session:SessionDep,current_user:User=Depends(get_current_user)):
    task=session.get(Task,task_id)
    if task.owner_id != current_user.user_id:
        raise HTTPException(status_code=401,detail="unauthorized")

    task.title=task_update.title
    task.description=task_update.description


    session.commit()
    session.refresh(task)

    return task

@app.delete("/task")
async def delete_task(task_id:int,session:SessionDep,current_user:User=Depends(get_current_user)):
    task=session.get(Task,task_id)

    session.delete(task)
    session.commit()

    return task