const [create, get, status, credential] = ['create', 'get', 'status', 'credential'].map(id => document.getElementById(id));
const ended = 'credential ID が表示されていれば控え、Windows Hello の画面とこのブラウザーを閉じてから、登録の一覧と削除に進んでください。';

async function post(name, body = {}) {
  const response = await fetch(name, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  if (!response.ok) throw new DOMException('', response.status === 409 ? 'StepAlreadyUsed' : 'HttpError');
  return response.json();
}

// Counts from before the request, so a delayed answer cannot start a ceremony that outlives the trial.
async function ceremony(name) {
  const asked = performance.now(), options = await post(name);
  if (options.ended) throw new DOMException('', 'Expired');
  const left = options.timeout - (performance.now() - asked);
  if (left <= 0) throw new DOMException('', 'TimeoutError');
  // Browsers treat options.timeout only as a hint.
  return { options, signal: AbortSignal.timeout(left) };
}

async function step(button, action) {
  button.disabled = true;
  try { status.textContent = await action(); }
  catch (error) {
    status.textContent = `中止しました（${error.name}）。再試行はしません。${ended}`;
    await post('stop', { reason: error.name }).catch(() => {});
  }
}

create.addEventListener('click', () => step(create, async () => {
  // Checked before anything is created: this trial never sets up Windows Hello.
  if (!await globalThis.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable()) throw new DOMException('', 'NoPlatformVerification');
  const { options, signal } = await ceremony('register-options');
  const created = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options), signal });
  // Shown before the server answers, so the key can be deleted even if the connection is lost.
  credential.textContent = created.id;
  if ((await post('register', created.toJSON())).ended) return `登録を検証できませんでした。${ended}`;
  get.disabled = false;
  return '登録を一つ作りました。2 に進んでください。';
}));

get.addEventListener('click', () => step(get, async () => {
  const { options, signal } = await ceremony('assert-options');
  const assertion = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options), signal });
  await post('assert', assertion.toJSON());
  return `応答を送りました。${ended}`;
}));
