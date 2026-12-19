from shadow_hunter.hunter import routes_from_source

CODE = '''
@app.get("/a")
def a(): ...

@app.get("/b", dependencies=[Depends(verify_token)])
def b(): ...
'''


def test_extracts_routes_and_auth():
    routes = {r["path"]: r for r in routes_from_source(CODE)}
    assert set(routes) == {"/a", "/b"}
    assert not routes["/a"]["has_auth"]
    assert routes["/b"]["has_auth"]
