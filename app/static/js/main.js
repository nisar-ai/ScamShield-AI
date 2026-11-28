// Page details shared by the dashboard and the message analyzer.
// Analysis itself happens on the server. This file only updates the form.

document.addEventListener("DOMContentLoaded", function () {
  const year = document.getElementById("year");
  if (year) {
    year.textContent = String(new Date().getFullYear());
  }

  const navbar = document.querySelector(".site-nav");
  if (!navbar) {
    return;
  }

  function updateNavbar() {
    navbar.classList.toggle("site-nav-scrolled", window.scrollY > 8);
  }

  updateNavbar();
  window.addEventListener("scroll", updateNavbar, { passive: true });
});
