"""The blocker must remove executable markup while keeping the page readable."""

from siteguard.blocker import sanitize, scan_code


def test_strips_scripts_and_inline_handlers():
    source = (
        '<html><body onclick="bad()"><p>hello<script>alert(1)</script></p>'
        '<a href="javascript:alert(1)">link</a>'
        '<img src="data:image/png;base64,AAAA" onerror="bad()"></body></html>'
    )
    result = sanitize(source)
    assert "<script" not in result.html
    assert "onclick" not in result.html
    assert "onerror" not in result.html
    assert "javascript:" not in result.html
    assert "data:image/png" in result.html
    assert "hello" in result.html
    assert len(result.findings) >= 4


def test_keeps_safe_document_markup():
    source = (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width">'
        '<link rel="stylesheet" href="/style.css"></head>'
        '<body><h1>Hello &amp; welcome</h1><p>text</p></body></html>'
    )
    result = sanitize(source)
    assert "<!doctype html>" in result.html
    assert 'href="/style.css"' in result.html
    assert "<h1>Hello &amp; welcome</h1>" in result.html
    assert result.findings == []


def test_drops_iframes_forms_and_external_css():
    result = sanitize(
        '<iframe src="/x"></iframe><form action="/x"><input></form>'
        '<link rel="stylesheet" href="https://example.com/x.css">'
    )
    assert "iframe" not in result.html
    assert "<form" not in result.html
    assert "example.com" not in result.html
    assert len(result.findings) >= 3


def test_removes_inline_styles_and_noscript():
    result = sanitize("<style>@import url('/x.css');</style><noscript><b>x</b></noscript>")
    assert "<style" not in result.html
    assert "noscript" not in result.html
    assert len(result.findings) >= 2


def test_scan_code_finds_dangerous_apis():
    assert scan_code("var x = eval('1+1');")
    assert scan_code("const f = new Function('return 1');")
    assert scan_code("const s = document.createElement('script');")
    assert scan_code("const y = 1 + 2;") == []
