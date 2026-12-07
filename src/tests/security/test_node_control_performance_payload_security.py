from src.apps.node_manager.services.performance_query import parse_performance_record_query


def test_performance_query_rejects_unknown_fields_and_invalid_device() -> None:
    payload = {
        'device': 'arbitrary_table',
        'start_time': '2026-07-14T08:00:00Z',
        'end_time': '2026-07-14T09:00:00Z',
        'unexpected': True,
    }

    query, errors = parse_performance_record_query(payload)

    assert query is None
    assert errors
