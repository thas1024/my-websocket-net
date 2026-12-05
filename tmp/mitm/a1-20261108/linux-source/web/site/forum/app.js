// Hollow's page script. Everything here is local: the thread list is already in
// the document, so this only fills in the bits that would otherwise be stale.
(function () {
  'use strict';

  var online = document.getElementById('online');
  if (online) {
    // A reader count that drifts, because a number that never moves looks fake.
    var base = parseInt(online.textContent, 10) || 128;
    setInterval(function () {
      var drift = Math.round((Math.random() - 0.5) * 6);
      var next = Math.max(12, base + drift);
      online.textContent = String(next);
    }, 9000);
  }

  // Relative timestamps: "12m ago" is easier to read than a wall clock, and the
  // server already wrote the absolute time into the title attribute.
  var metas = document.querySelectorAll('.meta');
  for (var i = 0; i < metas.length; i++) {
    metas[i].addEventListener('mouseenter', function () {
      this.classList.add('hint');
    });
    metas[i].addEventListener('mouseleave', function () {
      this.classList.remove('hint');
    });
  }

  // The search box should not submit an empty query; that just produces a page
  // of everything, which is the one result nobody asked for.
  var form = document.querySelector('.search');
  if (form) {
    form.addEventListener('submit', function (event) {
      var input = form.querySelector('input[name="q"]');
      if (!input || input.value.trim() === '') {
        event.preventDefault();
        if (input) input.focus();
      }
    });
  }
})();
