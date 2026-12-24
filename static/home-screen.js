(() => {
  const slider = document.getElementById("adSlider");
  if (!slider) return;

  let startX = null;
  let startY = null;

  slider.addEventListener("pointerdown", (event) => {
    startX = event.clientX;
    startY = event.clientY;
  });

  slider.addEventListener("pointerup", (event) => {
    if (startX === null || startY === null) return;

    const deltaX = event.clientX - startX;
    const deltaY = event.clientY - startY;
    startX = null;
    startY = null;

    if (Math.abs(deltaX) < 35 || Math.abs(deltaX) < Math.abs(deltaY)) return;

    const slides = slider.querySelectorAll(".slide");
    if (slides.length < 2) return;

    const currentIndex = Array.from(slides).findIndex((slide) => slide.classList.contains("active"));
    const nextIndex = (currentIndex + (deltaX < 0 ? 1 : -1) + slides.length) % slides.length;
    setSlide("#adSlider", nextIndex, "ad");
  });

  slider.addEventListener("pointercancel", () => {
    startX = null;
    startY = null;
  });
})();
