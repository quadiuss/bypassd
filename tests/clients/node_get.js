require('https').get('https://store.steampowered.com/', r => { console.log('node', r.statusCode); r.resume(); })
  .on('error', e => console.log('node ERR', e.code || e.message));
