'use strict';
const sdk = window.ZTEPlusSDK;
const $ = id => document.getElementById(id);

async function load() {
  const st = await sdk.api('api/state');
  $('meta').textContent = `运行底座 v${st.runtime_version} · 局域网 ${st.lan_ip || '-'} · 设备数 ${st.device_count}`;
  $('note').value = st.note || '';
}

$('form').onsubmit = async e => {
  e.preventDefault();
  try {
    await sdk.api('api/note', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: $('note').value }),
    });
    sdk.toast('已保存', 'ok');
    await load();
  } catch (err) {
    sdk.toast(err.message, 'err');
  }
};

load().catch(err => sdk.toast(err.message, 'err'));
