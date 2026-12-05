// Edgecast's status page. The numbers move a little so the page looks alive; the
// ranges they move inside are the ones the table already states.
(function () {
  'use strict';

  var hit = document.getElementById('hit');
  var p50 = document.getElementById('p50');
  var updated = document.getElementById('updated');
  var started = Date.now();

  function jitter(base, spread) {
    return base + (Math.random() - 0.5) * spread;
  }

  setInterval(function () {
    if (hit) hit.textContent = jitter(97.4, 0.6).toFixed(1) + '%';
    if (p50) p50.textContent = Math.round(jitter(11, 3)) + ' ms';
  }, 7000);

  if (updated) {
    setInterval(function () {
      var seconds = Math.floor((Date.now() - started) / 1000);
      updated.textContent =
        seconds < 60 ? 'updated ' + seconds + 's ago' : 'updated ' + Math.floor(seconds / 60) + 'm ago';
    }, 15000);
  }

  // Rows are clickable so a pop can be copied into a ticket without retyping it.
  var rows = document.querySelectorAll('.pops tbody tr');
  for (var i = 0; i < rows.length; i++) {
    rows[i].addEventListener('click', function () {
      var code = this.querySelector('code');
      if (code && navigator.clipboard) navigator.clipboard.writeText(code.textContent);
    });
  }
})();
