# NEXORA — Database ERD (Planned)

Target database: **PostgreSQL 16**

```mermaid
erDiagram
    USERS {
        uuid id PK
        string username UK
        string email UK
        string password_hash
        string role "admin | analyst"
        boolean is_active
        timestamp created_at
    }

    EVENTS {
        uuid id PK
        timestamp timestamp
        timestamp ingested_at
        string source_type
        string host
        string source_ip
        string dest_ip
        int source_port
        int dest_port
        string protocol
        string username
        string event_type
        string action
        string status
        string severity
        text raw_message
        jsonb metadata
    }

    ALERTS {
        uuid id PK
        uuid event_id FK
        uuid incident_id FK "nullable"
        string engine "rule | trie | anomaly | correlation"
        string rule_id
        float anomaly_score
        string severity "low | medium | high | critical"
        float confidence
        string status "open | investigating | resolved | false_positive"
        text summary
        jsonb details
        timestamp created_at
    }

    INCIDENTS {
        uuid id PK
        string title
        string severity "low | medium | high | critical"
        string status "open | contained | resolved"
        jsonb graph_data
        text ai_summary "optional LLM output"
        uuid assigned_to FK "nullable -> USERS.id"
        timestamp created_at
        timestamp updated_at
    }

    EVENTS ||--o{ ALERTS : "triggers"
    INCIDENTS ||--o{ ALERTS : "groups"
    USERS ||--o{ INCIDENTS : "investigates"
```

## Notes
- SQLAlchemy ORM models will live under `backend/app/models/`.
- Alembic migrations will be added once database models are finalized.
