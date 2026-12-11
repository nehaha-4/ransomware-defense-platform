def test_health_reports_loaded_config(offline_api):
    response = offline_api.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "api"
    assert body["config_files_loaded"], "config/ YAML should be loaded"


def test_dependency_health_reports_unreachable_services(offline_api):
    response = offline_api.get("/health/dependencies")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"]["status"] == "unreachable"
    assert body["redis"]["status"] == "unreachable"


def test_database_outage_returns_structured_503(offline_api):
    response = offline_api.get("/api/risk/events")
    assert response.status_code == 503
    body = response.json()
    assert body["available"] is False
    assert body["error"] == "database_unavailable"
    assert response.headers["X-Request-ID"] == body["request_id"]
