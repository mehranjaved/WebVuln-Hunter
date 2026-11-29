"""INTENTIONALLY INSECURE LOCAL TRAINING FIXTURE. Never expose beyond loopback."""
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title='WebVuln Hunter Local Training Lab')
# Deliberately permissive CORS headers are added only for local demonstrations.

@app.middleware('http')
async def intentionally_weak_headers(request, call_next):
    response = await call_next(request)
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Access-Control-Allow-Credentials'] = 'true'
    response.headers['Server'] = 'TrainingServer/0.1'
    return response

@app.get('/', response_class=HTMLResponse)
async def home():
    return """<!doctype html><html><head><title>Local Training Lab</title></head><body>
    <h1>WebVuln Hunter Training Lab</h1><p>Intentionally weak response headers for passive scanner practice.</p>
    <p>Try <a href='/search?q=hello'>/search?q=hello</a> for a reflected-output exercise.</p>
    <a href='/training/unsafe-form'>Unsafe form exercise</a></body></html>"""

@app.get('/search', response_class=HTMLResponse)
async def reflected_output(request: Request, q: str = ''):
    # INTENTIONALLY UNSAFE: unescaped reflection for isolated XSS learning only.
    return HTMLResponse(f"<html><title>Search</title><body><h1>Search results</h1><div>You searched: {q}</div></body></html>")

@app.get('/set-demo-cookie')
async def weak_cookie():
    response = PlainTextResponse('A deliberately weak training cookie was set.')
    response.headers.append('Set-Cookie', 'training_session=synthetic-demo-value; Path=/')
    return response

@app.get('/robots.txt', response_class=PlainTextResponse)
async def robots():
    return 'User-agent: *\nDisallow: /training-admin\n'

@app.get('/training-admin', response_class=HTMLResponse)
async def admin_hint():
    return '<h1>Training-only restricted area</h1><p>No real data is present.</p>'

if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='127.0.0.1', port=8010)


@app.get('/training/unsafe-form', response_class=HTMLResponse)
async def unsafe_form():
    # INTENTIONALLY WEAK: illustrative form only; it does not perform an action.
    return HTMLResponse("<html><title>Unsafe form lab</title><form method='POST' action='/training/no-op'><input name='display_name'><button>Submit</button></form></html>")

@app.post('/training/no-op', response_class=PlainTextResponse)
async def no_op():
    # No state is changed; this endpoint exists only to demonstrate a form.
    return PlainTextResponse('Training form received; no action was performed.')
