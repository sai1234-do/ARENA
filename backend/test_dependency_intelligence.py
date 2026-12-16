from io import BytesIO
import zipfile

from dependency_intelligence import analyze_archive, _python_graph


def make_zip(files):
    stream = BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return stream.getvalue()


def test_inventory_and_python_graph_without_network():
    data = make_zip({
        "requirements.txt": "requests==2.31.0\nflask==3.0.0\n",
        "main.py": "from app.routes import start\n\ndef main():\n    start()\n",
        "app/routes.py": "import requests\n\ndef start():\n    requests.get('https://example.com')\n",
    })
    result = analyze_archive(data, "fixture.zip", enrich_osv=False)
    assert result["summary"]["dependencies"] == 2
    assert result["call_graph"]["parsed_files"] == 2
    assert result["call_graph"]["functions"] == 2
    assert result["call_graph"]["call_edges"] == 1
    assert "main.main" in result["call_graph"]["reachable_functions"]
    assert "app.routes.start" in result["call_graph"]["reachable_functions"]
    assert result["summary"]["advisories"] == 0


def test_zip_path_traversal_is_not_extracted_or_read_as_source():
    data = make_zip({"../outside.py": "def main(): pass", "safe/main.py": "def main(): pass"})
    result = analyze_archive(data, "fixture.zip", enrich_osv=False)
    assert result["call_graph"]["parsed_files"] == 1


def test_dynamic_or_unresolved_calls_are_not_invented_as_edges():
    graph = _python_graph({"app.py": "def first():\n    dynamic_call()\n"})
    assert graph["call_edges"] == 0
    assert graph["reachable_functions"] == []
