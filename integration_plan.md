# HoneyTrap v2.0 Integration Plan: Detection Pipeline & Incident Manager

## A. Existing Event-Processing Flow

### Current Flow (honeypot_manager.py → _log_event → service handlers)

1. **Service Handler** (SSHService, FTPService, TelnetService, DBService):
   - Accepts incoming connection
   - Creates session record via `_create_session(service, ip)`
   - Reads credentials from client (username/password)
   - Generates `event_data` dict with all interaction details
     - Password is stored as `"***REDACTED***"` (synthetic, never real)
   - Calls `classify_attack(event_data, [])` — **classification with empty `recent_events` list**
   - Updates `event_data` with classification results (threat_score, risk_level, mitre_techniques)
   - Calls `self._log_event(event_data)`

2. **`BaseHoneypotService._log_event(event_data)`**:
   - Opens new DB session via `async_session_maker`
   - Strips/verifies password is `"***REDACTED***"` in event_data_copy
   - Creates `Event(**event_data_copy)` ORM object and commits to DB
   - Updates related Session's `event_count` and `risk_level`
   - Broadcasts event via WebSocket: `broadcast_event({...})`
   - **If classification starts with** `BRUTE_FORCE`, `EXPLOIT`, or `SCAN`:
     - Calls `alert_dedup_service.create_alert(alert_type, source_ip, message, event_id, classification)`
   - Returns `event.id`

3. **`AlertDeduplicationService.should_alert()`**:
   - Generates MD5 dedup key: `{alert_type}:{source_ip}:{classification}`
   - Checks in-memory `_cache` with 300-second window
   - If within window: increments count, returns False (deduplicated)
   - If outside window: stores `(now, 1)` in cache, returns True (new alert)

4. **WebSocket Broadcast** (`broadcast_event`/`broadcast_alert`):
   - Creates asyncio Task to send message to connected clients
   - Non-blocking, fire-and-forget

### Key Limitations of Current Flow

- `classify_attack(event_data, [])` always receives **empty recent_events**, so brute-force detection across multiple events from the same IP doesn't work
- Alert deduplication is inline in `_log_event`, separate from the detection pipeline
- No automatic incident creation from individual events
- Enrichment (IP fingerprint, country, ASN) not applied to events
- Recent event context for multi-event classification is unavailable

---

## B. Proposed Event-Processing Flow

### Integrated Flow (with detection pipeline & incident manager)

```
1. Service handler generates event_data (password already redacted)
2. Fetch recent events from DB for same source_ip (last N events, time window)
3. Call process_event(event_data, recent_events) from detector pipeline
   ├── EnrichmentStage: IP enrichment, fingerprint classification
   ├── ClassificationStage: classify_attack(event_data, recent_events) — NOW with real recent events!
   ├── AlertingStage: Generate alerts based on classification types
   └── PersistenceStage: Write Event to DB, set event.id, broadcast via WS
4. If classification is significant:
   → Call incident_manager.create_incident_from_event(event, classification)
   → Find correlated incident by source_ip within 60-min window
   → Create new incident OR add event to existing incident
5. Alert deduplication coordinated between pipeline and alert_dedup_service
6. WebSocket broadcast from pipeline PersistenceStage (service-level broadcast removed)
```

### Detailed Stage-by-Stage Flow

#### Stage 1: EnrichmentStage
- Enriches event with IP validation (private vs public)
- Determines country (LOCAL-LAB for private, UNKNOWN for public)
- Generates fingerprint based on service + payload + user-agent
- Stores enrichment in `context.enrichment`

#### Stage 2: ClassificationStage
- Calls `classify_attack(context.event_data, context.recent_events)`
- **Key improvement**: `recent_events` now contains real events from same IP
- Enables brute-force detection: counts failed AUTH_ATTEMPTS from same IP
- Detects brute-force tools (hydra, medusa, ncrack)
- Detects port scans (nmap, masscan, zmap)
- Detects web recon paths, exploit patterns
- Sets `context.classification`, `context.threat_score`, `context.risk_level`, `context.mitre_techniques`

#### Stage 3: AlertingStage
- Inspects `context.classification` for known types: BRUTE_FORCE, EXPLOIT_ATTEMPT, SERVICE_SCAN, PORT_SCAN, HONEYTOKEN_TRIGGERED, BRUTE_FORCE_TOOL
- Creates alert dicts for each matching type
- Calls `broadcast_alert(alert)` — WebSocket broadcast

#### Stage 4: PersistenceStage
- Creates Event ORM object with full enrichment data
  - Password redacted to `"***REDACTED***"`
  - Sets `threat_score`, `classification`, `mitre_techniques`, `confidence`
  - Sets `fingerprint`, `country` from enrichment
  - Associates with `session_id`
- Commits event to DB, refreshes to get `event.id`
- Creates Alert ORM objects from `context.alerts` list
- Broadcasts event via WebSocket: `broadcast_event({event summary})`
- **Returns context.event_data["id"] = event.id**

#### Stage 5: Incident Correlation (post-pipeline)
- If classification threat_score >= certain threshold or classification contains key types:
- Call `incident_manager.create_incident_from_event(event, classification)`
- `_find_correlated_incident(db, event)`:
  - Queries open/in-progress incidents for same source_ip within 60-min window
  - If found: adds event to existing incident via `_add_event_to_incident()`
  - If not found: creates new Incident with first event
- `_add_event_to_incident()`:
  - Adds IncidentEvent linkage
  - Updates incident.event_count, last_seen, duration_seconds
  - Merges classification strings, mitre_techniques
  - Increments alert_count

#### Stage 6: Alert Deduplication Coordination
- Pipeline's AlertingStage generates alerts; PersistenceStage writes to DB
- Must coordinate with `alert_dedup_service` to avoid duplicate alerts
- **Strategy**: Pipeline uses same `alert_dedup_service` instance for dedup key generation
- Or: Service-layer alert creation removed; pipeline handles all alert creation with dedup

---

## C. Exact Files Requiring Changes

### 1. `backend/services/honeypot_manager.py` — Primary Integration Point

**Changes needed:**
- Import `process_event` from `detector.pipeline`
- Modify service handlers (SSHService, FTPService, TelnetService, DBService) to:
  - Fetch recent events from DB for same `source_ip` (last 10-20 events within 60-min window)
  - Call `process_event(event_data, recent_events)` instead of inline `classify_attack(event_data, [])`
  - After pipeline processing, call `incident_manager.create_incident_from_event(event, classification)`
  - Reduce/remove inline alert creation in `_log_event()` (coordinate with pipeline)
- Update `_log_event()` to work as fallback when pipeline is unavailable
- Ensure password redaction persists through all code paths

### 2. `detector/pipeline.py` — Already Functional, Minor Adjustments

**Changes needed:**
- The pipeline is well-structured; may need to ensure `async_session_maker` import works in all contexts
- `process_event()` already handles exceptions per stage (try/except with logging)
- Consider adding `recent_events` parameter documentation/clarification
- The `AlertingStage` should use `alert_dedup_service` for dedup key generation, or service layer should be adjusted

### 3. `backend/services/incident_manager.py` — Already Well-Designed

**Changes needed:**
- Minor: Ensure `create_incident_from_event()` receives event with proper `id`, `source_ip`, `timestamp`, `service`, `classification`
- The method already handles: correlated incident finding, event addition, classification merging, MITRE technique merging
- May need to import `classify_attack`/`map_to_mitre` from correct location (already imported)
- No fundamental changes needed; just integration hook

### 4. `backend/services/alert_dedup.py` — Coordination Required

**Changes needed:**
- May need to adjust dedup window or key generation to coordinate with pipeline
- Current: in-memory `_cache` with 300-second window
- Integration option: pass dedup service instance to pipeline, or have pipeline use the global `alert_dedup_service`
- Ensure that when pipeline creates alerts, it also checks/reduces via the dedup service
- Or: Remove inline alert creation from `_log_event()` and let pipeline handle all alerts via dedup

### 5. `backend/services/incident.py` — No Changes Needed

- `classify_attack(event_data, recent_events)` already supports recent events for multi-event correlation
- `calculate_risk_level(score)`, `map_to_mitre(classification)` — already functional
- These are pure functions; no integration changes required

### 6. `backend/models/models.py` — No Changes Needed

- Event, Incident, IncidentEvent, Alert models already support all required fields
- Classification, mitre_techniques, threat_score, severity, password redaction all supported
- No schema changes required

---

## D. Potential Concurrency and Database Risks

### 1. Race Conditions in Incident Creation

- **Scenario**: Two events from same IP within 60-min window arrive simultaneously
- **Risk**: Both could pass `_find_correlated_incident()` check and create duplicate incidents, or both try to add to the same incident causing inconsistent state
- **Mitigation**: 
  - Use DB-level locking (SELECT FOR UPDATE) when querying for correlated incidents
  - Serialize incident creation per source_ip using asyncio Lock
  - Validate incident doesn't already contain the event_id before adding

### 2. Pipeline Stage Failure Cascading

- **Scenario**: One pipeline stage (e.g., PersistenceStage) fails after ClassificationStage succeeded
- **Risk**: Event has classification but wasn't persisted; incident manager may never receive the event
- **Mitigation**:
  - Each stage has try/except in `pipeline.run()` — failure doesn't stop subsequent stages
  - Consider transactional consistency: if PersistenceStage fails, roll back earlier stage effects
  - Log failures clearly; event data still available in context for retry

### 3. DB Session Management Conflicts

- **Scenario**: Service handler opens session in `_log_event()`, pipeline opens separate session in each stage
- **Risk**: Two concurrent transactions on same tables, potential deadlocks or constraint violations
- **Mitigation**:
  - Use same async_session_maker across all stages for a single event
  - Ensure sessions are properly closed after each stage
  - Consider passing a single session through the pipeline, or using scoped sessions

### 4. In-Memory Dedup Cache Inconsistency

- **Scenario**: `alert_dedup_service._cache` is per-process; pipeline and service may have different cache states
- **Risk**: Same event could generate duplicate alerts if pipeline and service both create alerts independently
- **Mitigation**:
  - Coordinate: decide whether pipeline or service creates alerts, not both
  - If both create: ensure same dedup key generation logic
  - Or: Use DB-persisted dedup state instead of in-memory cache

### 5. WebSocket Broadcast Duplication

- **Scenario**: Both pipeline's PersistenceStage and service-level code call `broadcast_event()`
- **Risk**: Connected dashboard clients receive duplicate event messages
- **Mitigation**:
  - Remove broadcast from service `_log_event()`; rely on pipeline's PersistenceStage only
  - Or: Add dedup on WS message type+id to prevent duplicate processing
  - The pipeline already broadcasts; service-level broadcast should be removed

### 6. Password Redaction Edge Cases

- **Scenario**: Some event type or code path misses password redaction
- **Risk**: Credentials leak through logs, DB, or WebSocket
- **Mitigation**:
  - Centralize redaction in one place (pipeline's PersistenceStage or `_log_event()`)
  - Ensure all event_data dicts have password field before storage
  - Add assertion/tests that password is always `"***REDACTED***"` in stored events

### 7. Recent Events Query Performance

- **Scenario**: Fetching recent events from DB for every honeypot interaction
- **Risk**: DB query overhead with high event volume
- **Mitigation**:
  - Limit recent events to last 10-20 events per IP
  - Use indexed query: `Event.source_ip == ip AND Event.timestamp > now - window`
  - Cache recent events per IP in memory with TTL
  - Only fetch when classification would benefit (AUTH_ATTEMPT events)

---

## E. Required Tests

### 1. Pipeline Integration Tests (isolated in-memory DB)

**Test: `test_pipeline_password_redaction`**
- Synthetic event with real password → `process_event()` → verify stored Event has `password == "***REDACTED***"`
- Verify `context.event_data["password"] == "***REDACTED***"`
- Assert password not in logs

**Test: `test_pipeline_classification_with_recent_events`**
- Create multiple AUTH_ATTEMPT events from same IP via pipeline
- Verify brute-force detection triggers when failed_logins >= 5
- Verify classification changes based on recent event count

**Test: `test_pipeline_enrichment`**
- Event with known IP/user-agent → verify fingerprint, country, is_private enrichment
- Private IP should get country="LOCAL-LAB", asn="LOCAL"

### 2. Incident Correlation Tests

**Test: `test_incident_correlation_same_ip`**
- Generate 3 events from same IP within 60-min window
- Verify `incident_manager.create_incident_from_event()` creates single incident
- Verify subsequent events add to same incident (event_count increments)

**Test: `test_incident_correlation_different_ips`**
- Generate events from different IPs
- Verify separate incidents created per source_ip

**Test: `test_incident_no_duplicate_events`**
- Same event_id added to incident twice
- Verify IncidentEvent linkage doesn't create duplicate entries

### 3. Alert Deduplication Coordination Tests

**Test: `test_dedup_pipeline_and_service_coordinated`**
- Same event triggers both pipeline and service alert creation
- Verify only one alert stored in DB
- Verify dedup key consistency

**Test: `test_dedup_window_behavior`**
- Alert within 300-second window → deduplicated
- Alert after 300-second window → new alert created

### 3. API Contract Tests

**Test: `test_events_list_endpoint_unchanged`**
- GET /api/v1/events returns paginated events
- Verify password redaction in response (password == "***REDACTED***")

**Test: `test_incidents_list_endpoint_unchanged`**
- GET /api/v1/incidents returns paginated incidents
- Verify incident creation still works after pipeline integration

**Test: `test_dashboard_stats_unchanged`**
- Dashboard stats page loads without errors
- KPI values still render correctly

### 4. Failure Handling Tests

**Test: `test_pipeline_db_failure_safe`**
- Simulate DB failure during pipeline processing
- Verify no partial events stored
- Verify event handler doesn't block/crash
- Verify fallback to existing _log_event behavior

**Test: `test_pipeline_stage_isolation`**
- Fail one stage (e.g., EnrichmentStage) and verify others still run
- Verify context propagation between stages works despite partial failures

### 5. End-to-End Flow Test

**Test: `test_full_honeypot_event_flow`**
1. Simulate SSH authentication attempt
2. Verify event stored in DB with redaction
3. Verify classification includes brute-force if enough failures
4. Verify incident created/correlated
5. Verify alert generated with deduplication
6. Verify WebSocket event broadcast
7. Verify API endpoints return correct data

---

## F. Implementation Order

### Phase 1: Foundation — Pipeline Integration in Honeypot Manager (1-2 weeks)

**Step 1.1**: Modify `backend/services/honeypot_manager.py`
- Import `process_event` from `detector.pipeline`
- Import `incident_manager` from `backend.services.incident`
- Import `alert_dedup_service` from `backend.services.alert_dedup`
- Add helper function `get_recent_events(db_session, source_ip, limit=20, window_minutes=60)` to fetch recent events from DB

**Step 1.2**: Modify service handlers to use pipeline
- In `SSHService.handle_connection()`: After generating `event_data`, fetch recent events, call `process_event(event_data, recent_events)`
- Store `event.id` from pipeline result
- After pipeline, call `incident_manager.create_incident_from_event(event, classification)`
- Reduce inline `classify_attack()` call — pipeline now handles classification
- Keep `_log_event()` as fallback for error cases

**Step 1.3**: Coordinate alert creation
- Remove `alert_dedup_service.create_alert()` call from `_log_event()` 
- Rely on pipeline's PersistenceStage for alert creation with dedup
- If pipeline alert creation skipped, service still creates alert via dedup service

**Step 1.4**: Update `_log_event()` password redaction
- Ensure password redaction happens at the pipeline level too
- Add assertion/verification that all event_data passwords are redacted

**Step 1.5**: Write basic integration tests with in-memory DB
- Run existing test suite to ensure no regressions
- Add `test_pipeline_basic_redaction` test

### Phase 2: Incident Manager Integration (1 week)

**Step 2.1**: Verify `create_incident_from_event()` works with pipeline-generated events
- Ensure event has `id`, `source_ip`, `timestamp`, `service`, `classification` set correctly
- Test `_find_correlated_incident()` with pipeline events
- Test `_add_event_to_incident()` merges classification/mitre techniques correctly

**Step 2.2**: Add incident creation trigger in pipeline flow
- After PersistenceStage sets `event.id`, trigger incident manager
- Pass `classification` dict from classification stage
- Handle case where classification is "NORMAL" — no incident created

**Step 2.3**: Test incident correlation scenarios
- Multiple events from same IP → single incident
- Events from different IPs → separate incidents
- Events spanning >60-min window → new incidents

### Phase 3: Alert Dedup Coordination (1 week)

**Step 3.1**: Decide alert creation ownership
- Option A: Pipeline creates all alerts via `alert_dedup_service.should_alert()`
- Option B: Service layer creates alerts, pipeline skips alert stage
- Choose based on which gives better dedup coverage

**Step 3.2**: If Option A — Pipeline uses alert_dedup_service
- Import `alert_dedup_service` in pipeline
- In AlertingStage, before creating alert, call `await alert_dedup_service.should_alert()`
- If False, skip alert creation (don't add to context.alerts)
- If True, create alert and store in cache

**Step 3.2**: If Option B — Service layer keeps alert creation
- Remove pipeline's AlertingStage alert broadcasting
- Keep service-level `_log_event()` alert creation
- Ensure dedup keys match between pipeline and service

**Step 3.3**: Test deduplication scenarios
- Same IP, same classification, within window → one alert
- Same IP, same classification, after window → second alert
- Different classifications → separate alerts

### Phase 4: Concurrency and Safety (1 week)

**Step 4.1**: Add DB error handling in pipeline stages
- Wrap DB operations in try/except with SQLAlchemyError
- On failure: log error, return context without persisting
- Ensure no partial state left in DB

**Step 4.2**: Add incident creation locking
- Use asyncio Lock per source_ip for incident creation
- Prevent concurrent duplicate incident creation
- Release lock after incident created/added

**Step 4.3**: Ensure password redaction in all code paths
- Add unit test that checks password field in all event types
- Verify DB stored events always have password == "***REDACTED***"
- Verify WS broadcast messages have password redacted

**Step 4.4**: Add failure recovery tests
- Simulate DB timeout, connection loss
- Verify pipeline doesn't block event handler
- Verify events still logged even if pipeline fails (fallback to _log_event)

### Phase 5: Testing and Verification (1-2 weeks)

**Step 5.1**: Run full existing test suite
- `pytest backend/tests/` — ensure all pass
- `pytest tests/` — ensure all pass
- Verify no regressions in auth, health, pipeline security tests

**Step 5.2**: Write new integration test suite
- `tests/test_pipeline_integration.py` — pipeline with in-memory DB
- `tests/test_incident_integration.py` — incident correlation
- `tests/test_dedup_integration.py` — alert deduplication

**Step 5.3**: Manual verification
- Start honeypot services
- Generate test events via API or direct connection
- Verify dashboard displays events/incidents/alerts correctly
- Verify WebSocket real-time updates

**Step 5.4**: Performance validation
- Measure event processing latency with pipeline added
- Ensure no significant blocking of asyncio event handlers
- Verify DB query performance for recent events fetch

### Phase 6: Deployment Preparation (1 week)

**Step 6.1**: Update API documentation if contracts change
**Step 6.2**: Create migration plan if any DB schema changes needed (likely none)
**Step 6.3**: Prepare rollback plan if integration causes issues
**Step 6.4**: Final security review — ensure no credential leakage
**Step 6.5**: Deploy to staging, validate end-to-end