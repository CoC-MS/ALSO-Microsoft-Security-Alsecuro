(function () { var t = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';   // the server writes the saved theme into the page (the port, and so localStorage, changes on every start)
 try { var s = localStorage.getItem('aso-theme'); if (s === 'dark' || s === 'light') { t = s; } } catch (e) { } document.documentElement.setAttribute('data-theme', t); })();
