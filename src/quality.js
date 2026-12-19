'use strict';
// Repo health audit for /vempire quality. Pure scoring over API listings.
const CHECKS=[
 {key:'readme',label:'README',weight:15,fix:'Add README.md with what it does, install, usage and authorised-use note'},
 {key:'license',label:'LICENSE',weight:10,fix:'Add a LICENSE file (MIT recommended)'},
 {key:'security',label:'SECURITY.md',weight:10,fix:'Add SECURITY.md with private reporting contact'},
 {key:'contributing',label:'CONTRIBUTING',weight:5,fix:'Add CONTRIBUTING.md so contributors know the rules'},
 {key:'ci',label:'CI workflow',weight:20,fix:'Add .github/workflows/ci.yml running the test suite on push/PR'},
 {key:'tests',label:'Tests',weight:20,fix:'Add a tests/ directory with automated tests'},
 {key:'gitignore',label:'.gitignore',weight:5,fix:'Add .gitignore for build artefacts and secrets'},
 {key:'ciGreen',label:'Recent CI green',weight:10,fix:'Fix the failing CI run on the default branch'},
 {key:'lowStale',label:'Low stale backlog',weight:5,fix:'Triage stale open issues/PRs (run /vempire stale)'},
];
function names(list){return new Set((Array.isArray(list)?list:[]).map(x=>String((x&&x.name)||x||'').toLowerCase()));}
function auditQuality({root=[],workflows=[],runs=[],staleCount=0}={}){
 const r=names(root),w=names(workflows);
 const has=(...ns)=>ns.some(n=>r.has(n));
 const latest=(Array.isArray(runs)?runs:[]).find(x=>x&&x.status==='completed');
 const present={
  readme:has('readme.md','readme','readme.rst'),
  license:has('license','license.md','license.txt','copying'),
  security:has('security.md','security'),
  contributing:has('contributing.md','contributing'),
  ci:[...w].some(n=>/\.ya?ml$/.test(n)),
  tests:has('tests','test','__tests__','spec'),
  gitignore:has('.gitignore'),
  ciGreen:Boolean(latest&&latest.conclusion==='success'),
  lowStale:Number(staleCount||0)<=5,
 };
 let score=0;const checks=CHECKS.map(c=>{const ok=Boolean(present[c.key]);if(ok)score+=c.weight;return{...c,ok};});
 const grade=score>=90?'A':score>=75?'B':score>=60?'C':score>=40?'D':'F';
 return{score,grade,checks,missing:checks.filter(c=>!c.ok),staleCount:Number(staleCount||0),
  ciStatus:latest?String(latest.conclusion||latest.status):'no completed runs found'};
}
module.exports={CHECKS,auditQuality};
