import re
from html.parser import HTMLParser

from demo import ARABIC, HOSTILE
from test_data import report  # noqa: F401 - a fixture

from gcpguard.export.html import to_html
from gcpguard.report import Report


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data: str) -> None:
        self.text.append(data)


def read(report: Report) -> tuple[str, Collector]:  # noqa: F811
    html = to_html(report)
    parser = Collector()
    parser.feed(html)
    return html, parser


def test_no_script_no_links_no_events(report: Report) -> None:  # noqa: F811
    _, page = read(report)
    for tag, attrs in page.tags:
        assert tag not in ("script", "iframe", "object", "embed", "form", "link", "base"), tag
        assert "style" not in attrs, "inline styles would need a weaker policy"
        for name, value in attrs.items():
            assert not name.startswith("on"), name
            if name in ("href", "src"):
                assert (value or "").startswith(("#", "data:image/png")), value


def test_the_content_policy_is_strict(report: Report) -> None:  # noqa: F811
    _, page = read(report)
    policy = next(a["content"] for t, a in page.tags if t == "meta" and a.get("http-equiv"))
    assert policy is not None and "default-src 'none'" in policy
    assert "unsafe" not in policy
    assert len(re.findall(r"'sha256-[A-Za-z0-9+/=]+'", policy)) == 1


def test_names_are_text_and_keep_their_direction(report: Report) -> None:  # noqa: F811
    _, page = read(report)
    text = "".join(page.text)
    assert "<script>alert(1)</script>" in text and "[@click=app.quit]" in HOSTILE
    assert ARABIC in text
    assert any(attrs.get("dir") == "auto" for _, attrs in page.tags)


def test_everything_important_is_there(report: Report) -> None:  # noqa: F811
    _, page = read(report)
    text = " ".join("".join(page.text).split())
    for words in (
        report.verdict,
        report.proven,
        "not covered",
        "Cut here",
        "Confidential",
        "apigee",
    ):
        assert words in text, words
