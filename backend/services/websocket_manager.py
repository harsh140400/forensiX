"""
ForensiX - WebSocket Manager
Real-time analysis progress and notification delivery
"""
import json
import logging
from typing import Dict, Set, Any
from fastapi import WebSocket
from datetime import datetime

logger = logging.getLogger(__name__)


class ConnectionManager:
    """Manages active WebSocket connections per user."""

    def __init__(self):
        # user_id -> set of WebSocket connections
        self.active_connections: Dict[int, Set[WebSocket]] = {}
        # Global broadcast connections (admins)
        self.admin_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket, user_id: int):
        await websocket.accept()
        if user_id not in self.active_connections:
            self.active_connections[user_id] = set()
        self.active_connections[user_id].add(websocket)
        logger.info(f"WebSocket connected: user_id={user_id}, total_connections={self.total_connections()}")
        
        # Send welcome message
        await self.send_to_user(user_id, {
            "type": "connection_established",
            "message": "Connected to ForensiX real-time service",
            "timestamp": datetime.now().isoformat(),
        })

    def disconnect(self, websocket: WebSocket, user_id: int):
        if user_id in self.active_connections:
            self.active_connections[user_id].discard(websocket)
            if not self.active_connections[user_id]:
                del self.active_connections[user_id]
        logger.info(f"WebSocket disconnected: user_id={user_id}")

    async def send_to_user(self, user_id: int, data: Dict[str, Any]):
        """Send message to all connections for a specific user."""
        if user_id in self.active_connections:
            dead_connections = set()
            for connection in self.active_connections[user_id]:
                try:
                    await connection.send_json(data)
                except Exception:
                    dead_connections.add(connection)
            # Cleanup dead connections
            self.active_connections[user_id] -= dead_connections

    async def broadcast(self, data: Dict[str, Any]):
        """Broadcast to all connected users."""
        dead_users = []
        for user_id, connections in self.active_connections.items():
            dead_connections = set()
            for connection in connections:
                try:
                    await connection.send_json(data)
                except Exception:
                    dead_connections.add(connection)
            connections -= dead_connections
            if not connections:
                dead_users.append(user_id)
        for user_id in dead_users:
            del self.active_connections[user_id]

    async def send_analysis_progress(
        self, user_id: int, analysis_id: int, progress: int,
        status: str, message: str = "", result: Any = None
    ):
        """Send analysis progress update."""
        await self.send_to_user(user_id, {
            "type": "analysis_progress",
            "analysis_id": analysis_id,
            "progress": progress,
            "status": status,
            "message": message,
            "result": result,
            "timestamp": datetime.now().isoformat(),
        })

    async def send_notification(self, user_id: int, title: str, message: str, level: str = "info"):
        """Send notification to user."""
        await self.send_to_user(user_id, {
            "type": "notification",
            "title": title,
            "message": message,
            "level": level,  # info, success, warning, error
            "timestamp": datetime.now().isoformat(),
        })

    async def send_case_update(self, user_id: int, case_id: int, update_type: str, data: Any = None):
        """Send case update notification."""
        await self.send_to_user(user_id, {
            "type": "case_update",
            "case_id": case_id,
            "update_type": update_type,
            "data": data,
            "timestamp": datetime.now().isoformat(),
        })

    def total_connections(self) -> int:
        return sum(len(conns) for conns in self.active_connections.values())

    def connected_users(self) -> list:
        return list(self.active_connections.keys())


ws_manager = ConnectionManager()
