// Vault's file list. Filtering and sorting happen on the rows already in the
// document — the server renders the first page, this only reorders it.
(function () {
  'use strict';

  var rows = Array.prototype.slice.call(document.querySelectorAll('#rows tr'));
  var filter = document.getElementById('filter');
  var sort = document.getElementById('sort');
  var summary = document.getElementById('summary');
  var tbody = document.getElementById('rows');

  function apply() {
    var needle = filter ? filter.value.trim().toLowerCase() : '';
    var visible = rows.filter(function (row) {
      return row.getAttribute('data-name').indexOf(needle) !== -1;
    });

    var key = sort ? sort.value : 'name';
    visible.sort(function (a, b) {
      if (key === 'name') {
        return a.getAttribute('data-name').localeCompare(b.getAttribute('data-name'));
      }
      var av = parseFloat(a.getAttribute('data-' + key)) || 0;
      var bv = parseFloat(b.getAttribute('data-' + key)) || 0;
      return bv - av;
    });

    rows.forEach(function (row) {
      row.style.display = 'none';
    });
    visible.forEach(function (row) {
      row.style.display = '';
      tbody.appendChild(row);
    });

    if (summary) {
      summary.textContent =
        visible.length === rows.length
          ? rows.length + ' items'
          : visible.length + ' of ' + rows.length + ' items';
    }
  }

  if (filter) filter.addEventListener('input', apply);
  if (sort) sort.addEventListener('change', apply);

  var upload = document.getElementById('upload');
  if (upload) {
    upload.addEventListener('click', function () {
      upload.textContent = 'Choose files…';
      setTimeout(function () {
        upload.textContent = 'Upload';
      }, 1200);
    });
  }
})();
