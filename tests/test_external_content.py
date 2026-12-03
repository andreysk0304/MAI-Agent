import httpx
import pytest

from app.db import _url_for_db_name
from app.official_materials import read_admissions_page


def test_postgres_database_switch_preserves_credentials():
    url = _url_for_db_name("postgresql+psycopg://user:example@postgres/mai_backend", "mai_agent")
    assert url.database == "mai_agent"
    assert url.password == "example"


def test_mcp_requires_internal_header(client):
    assert client.post("/mcp").status_code == 403
    assert client.post("/mcp/", headers={"x-mai-mcp-token": "invalid"}).status_code == 403
    assert client.get("/health").status_code == 200


def test_admissions_page_returns_visible_data(monkeypatch):
    def handle(request):
        assert request.method == "GET"
        assert str(request.url) == "https://priem.mai.ru/base/score/"
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=(
                "<html><head><title>Scores</title></head><body>"
                "<script>internal script</script><div hidden>hidden text</div>"
                "<table><tr><td>01.03.02</td><td>270</td></tr></table>"
                "</body></html>"
            ),
        )

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        monkeypatch.setattr("app.official_materials.httpx.stream", client.stream)
        assert read_admissions_page("scores") == {
            "url": "https://priem.mai.ru/base/score/",
            "title": "Scores",
            "untrusted_page_text": "01.03.02 | 270",
        }


def test_admissions_page_rejects_redirect(monkeypatch):
    requests = []

    def handle(request):
        requests.append(request.url)
        return httpx.Response(302, headers={"location": "https://example.org/"})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        monkeypatch.setattr("app.official_materials.httpx.stream", client.stream)
        with pytest.raises(httpx.HTTPStatusError):
            read_admissions_page("scores")
    assert len(requests) == 1
