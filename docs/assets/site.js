const menuButton=document.querySelector('.menu-toggle');
const menu=document.querySelector('.nav-links');
if(menuButton&&menu){menuButton.addEventListener('click',()=>{const open=menu.classList.toggle('open');menuButton.setAttribute('aria-expanded',String(open));});menu.querySelectorAll('a').forEach(link=>link.addEventListener('click',()=>{menu.classList.remove('open');menuButton.setAttribute('aria-expanded','false')}));}
const themeButton=document.querySelector('.theme-toggle');
const themeRoot=document.documentElement;
let savedTheme=null;
try{savedTheme=localStorage.getItem('lac-theme')}catch{}
function setTheme(theme){const dark=theme==='dark';themeRoot.dataset.theme=dark?'dark':'light';if(themeButton){themeButton.textContent=dark?'☀':'☾';themeButton.setAttribute('aria-pressed',String(dark));themeButton.setAttribute('aria-label',dark?'Switch to light mode':'Switch to dark mode');themeButton.title=dark?'Switch to light mode':'Switch to dark mode';}}
setTheme(savedTheme|| (window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'));
if(themeButton){themeButton.addEventListener('click',()=>{const next=themeRoot.dataset.theme==='dark'?'light':'dark';setTheme(next);try{localStorage.setItem('lac-theme',next)}catch{}})}
const items=document.querySelectorAll('.reveal');
if('IntersectionObserver'in window&&!window.matchMedia('(prefers-reduced-motion: reduce)').matches){const observer=new IntersectionObserver(entries=>entries.forEach(entry=>{if(entry.isIntersecting){entry.target.classList.add('is-visible');observer.unobserve(entry.target)}}),{threshold:.12});items.forEach(item=>observer.observe(item));}else{items.forEach(item=>item.classList.add('is-visible'));}
