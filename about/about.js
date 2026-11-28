const projectName = location.pathname.split('/').filter(Boolean)[0];
const projectSite = location.hostname.endsWith('github.io');
const base = projectSite && ['delayer.ru', 'delayer.org'].includes(projectName) ? `/${projectName}` : '';
document.getElementById('en-link').href = languagePath('delayer.org');
document.getElementById('ru-link').href = languagePath('delayer.ru');
document.getElementById('game-link').href = `${base}/`;
document.querySelector('.home').href = `${base}/`;
function languagePath(project) {
  return projectSite ? `/${project}/about/` : `https://${project}/about/`;
}
