from nicymage import history


def test_scans_are_kept_per_image_in_order():
    for score in (1, 2):
        history.record_scan("nginx:latest", "sha256:x", {"score": score, "verdict": "LOW"}, {"LOW": score})
    history.record_scan("redis:7", "sha256:y", {"score": 9, "verdict": "LOW"}, {})

    records = history.get_history("nginx:latest")
    assert [(record["score"], record["low"], record["critical"]) for record in records] == [(1, 1, 0), (2, 2, 0)]
