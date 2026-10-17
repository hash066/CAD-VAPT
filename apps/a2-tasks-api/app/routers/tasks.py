from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field

from app.deps import current_user, get_store
from app.store import Store

router = APIRouter()


class TaskIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=8000)
    status: str = Field(default="open", pattern="^(open|done)$")


class TaskOut(BaseModel):
    id: int
    owner_id: int
    title: str
    body: str
    status: str
    created_at: str


def require_owned_task(task_id: int, user: Any, store: Store) -> Any:
    task = store.task_by_id(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="not found")
    if user["role"] != "manager" and task["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
    return task


@router.get("/tasks", response_model=list[TaskOut])
def list_tasks(user: Any = Depends(current_user), store: Store = Depends(get_store)) -> list[TaskOut]:
    owner = None if user["role"] == "manager" else user["id"]
    return [TaskOut(**dict(row)) for row in store.list_tasks(owner)]


@router.post("/tasks", response_model=TaskOut, status_code=201)
def create_task(body: TaskIn, user: Any = Depends(current_user), store: Store = Depends(get_store)) -> TaskOut:
    row = store.create_task(user["id"], body.title, body.body)
    return TaskOut(**dict(row))


@router.get("/tasks/{task_id}", response_model=TaskOut)
def get_task(task_id: int, user: Any = Depends(current_user), store: Store = Depends(get_store)) -> TaskOut:
    return TaskOut(**dict(require_owned_task(task_id, user, store)))


@router.put("/tasks/{task_id}", response_model=TaskOut)
def update_task(
    task_id: int,
    body: TaskIn,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> TaskOut:
    require_owned_task(task_id, user, store)
    row = store.update_task(task_id, body.title, body.body, body.status)
    return TaskOut(**dict(row))


@router.delete("/tasks/{task_id}", status_code=204)
def delete_task(
    task_id: int,
    user: Any = Depends(current_user),
    store: Store = Depends(get_store),
) -> Response:
    require_owned_task(task_id, user, store)
    store.delete_task(task_id)
    return Response(status_code=204)
