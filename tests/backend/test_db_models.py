import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import Base  # noqa: E402
from app.models import Alert, Event, Incident, User  # noqa: E402


def test_models_crud_and_relationships() -> None:
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)

    with Session() as db:
        user = User(
            username="analyst1",
            email="analyst1@nexora.local",
            password_hash="hashed_pw",
            role="analyst",
        )
        event = Event(
            source_type="server",
            host="web-01",
            source_ip="203.0.113.10",
            event_type="failed_login",
            severity="high",
            raw_message="Failed password for root from 203.0.113.10 port 51234 ssh2",
            event_metadata={"ssh_port": 51234},
        )
        incident = Incident(
            title="SSH Brute Force Attempt",
            severity="high",
            status="open",
            assignee=user,
            graph_data={"nodes": ["203.0.113.10", "web-01"], "edges": []},
        )
        alert = Alert(
            event=event,
            incident=incident,
            engine="rule",
            rule_id="SSH_BRUTE_FORCE",
            severity="high",
            confidence=0.92,
            summary="Repeated failed SSH logins from 203.0.113.10",
        )
        db.add_all([user, event, incident, alert])
        db.commit()

        saved_incident = db.get(Incident, incident.id)
        assert saved_incident is not None
        assert saved_incident.assignee is not None
        assert saved_incident.assignee.username == "analyst1"
        assert len(saved_incident.alerts) == 1
        assert saved_incident.alerts[0].event.host == "web-01"
        assert saved_incident.alerts[0].event.event_metadata["ssh_port"] == 51234

    engine.dispose()
