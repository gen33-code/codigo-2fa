/**
 * Calcula la base del sitio para GitHub Pages (/codigo-2fa/) y Netlify (/).
 * En /c/<id> las rutas relativas se romperían; por eso se inserta <base>.
 */
(function () {
  var path = location.pathname || "/";
  var base = "/";
  var privateMatch = path.match(/^(.*\/)c\/[A-Za-z0-9_-]{6,64}\/?$/);
  if (privateMatch) {
    base = privateMatch[1] || "/";
  } else if (path.endsWith("/")) {
    base = path;
  } else {
    base = path.replace(/\/[^/]+$/, "/");
  }
  if (base.charAt(0) !== "/") base = "/" + base;
  window.__SITE_BASE__ = base;
  if (!document.querySelector("base")) {
    var tag = document.createElement("base");
    tag.setAttribute("href", base);
    var head = document.head;
    head.insertBefore(tag, head.firstChild);
  }
})();
