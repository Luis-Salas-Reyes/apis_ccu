from fastapi.security import OAuth2PasswordBearer
from fastapi import Depends, HTTPException
from jose import jwt, JWTError
from passlib.context import CryptContext
from datetime import datetime, timedelta
from dotenv import load_dotenv # hasta aca estan las librerias para los tokens
from fastapi import FastAPI, File, UploadFile
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr
import json
import shutil
import os
from typing import List, Optional

load_dotenv() # cargar el .env

app = FastAPI(title="CCU FastAPI")

from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = os.getenv("SECRET_KEY", "clave_secreta_temporal_123")
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


USERS_FILE = "users.json"
UPLOAD_DIR = os.path.join("uploads", "profile_pics")
os.makedirs(UPLOAD_DIR, exist_ok=True)
app.mount("/uploads", StaticFiles(directory="uploads"), name="uploads")

class UserRegister(BaseModel):
    name: str
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserChangePassword(BaseModel):
    email: EmailStr
    currentPassword: str
    newPassword: str

def read_users():
    try:
        if not os.path.exists(USERS_FILE):
            return []
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except:
        return []

def write_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2, ensure_ascii=False)

def crear_token(datos: dict):
    payload = datos.copy()
    payload["exp"] = datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Token inválido")
        return email
    except JWTError:
        raise HTTPException(status_code=401, detail="Token inválido o expirado")


@app.post("/register")
async def register(user: UserRegister):
    users = read_users()
    if any(u["email"] == user.email for u in users):
        return JSONResponse(status_code=400, content={"success": False, "message": "El usuario ya existe"})
    
    new_user = {
        "name": user.name, 
        "email": user.email, 
        "password": pwd_context.hash(user.password),
        "profile_pic": None
    }
    users.append(new_user)
    write_users(users)
    return {"success": True, "message": "Usuario registrado con éxito", "user": new_user}

@app.post("/login")
async def login(user: UserLogin):
    users = read_users()
    user_found = next((u for u in users if u["email"] == user.email), None)

    if not user_found or not pwd_context.verify(user.password, user_found["password"]):
        return JSONResponse(status_code=401, content={"success": False, "message": "Correo o contraseña incorrectos"})

    token = crear_token({"sub": user_found["email"]})
    
    return {
        "success": True, 
        "message": f"Bienvenido, {user_found['name']}", 
        "access_token": token,
        "user": user_found
    }

@app.put("/change-password")
async def change_password(data: UserChangePassword, current_user=Depends(get_current_user)):
    users = read_users()
    user_index = next((i for i, u in enumerate(users) if u["email"] == data.email), None)
    if user_index is None:
        return JSONResponse(status_code=404, content={"success": False, "message": "Usuario no encontrado"})
    
    if not pwd_context.verify(data.currentPassword, users[user_index]["password"]):
        return JSONResponse(status_code=401, content={"success": False, "message": "La contraseña actual es incorrecta"})
    
    users[user_index]["password"] = pwd_context.hash(data.newPassword)
    write_users(users)
    
    return {"success": True, "message": "Contraseña actualizada con éxito"}

@app.post("/upload-profile-pic/{email}")
async def upload_profile_pic(email: str, file: UploadFile = File(...), current_user=Depends(get_current_user)):
    users = read_users()
    user_index = next((i for i, u in enumerate(users) if u["email"] == email), None)

    if user_index is None:
        return JSONResponse(status_code=404, content={"success": False, "message": "Usuario no encontrado"})

    safe_email = email.replace("@", "_").replace(".", "_")
    file_extension = os.path.splitext(file.filename)[1]
    filename = f"{safe_email}_profile{file_extension}"
    file_path = os.path.join(UPLOAD_DIR, filename)

    try:
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
    except Exception as e:
        return JSONResponse(status_code=500, content={"success": False, "message": f"Error guardando archivo: {str(e)}"})

    relative_url = f"/uploads/profile_pics/{filename}"
    users[user_index]["profile_pic"] = relative_url
    write_users(users)

    return {
        "success": True, 
        "message": "Foto de perfil actualizada", 
        "profile_pic_url": relative_url
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)