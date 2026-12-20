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


def test_keeps_safe_markup():
    result = sanitize('<main><h1>Hello &amp; welcome</h1><p>text</p></main>')
    assert "<h1>Hello &amp; welcome</h1>" in result.html
    assert result.findings == []


def test_drops_iframes_and_forms():
    result = sanitize('<iframe src="/x"></iframe><form action="/x"><input></form>')
    assert "iframe" not in result.html
    assert "<form" not in result.html
    assert len(result.findings) >= 2


def test_scan_code_finds_dangerous_apis():
    assert scan_code("var x = eval('1+1');")
    assert scan_code("const f = new Function('return 1');")
    assert scan_code("const y = 1 + 2;") == []
