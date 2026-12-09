// Isolated UI review: synthetic responses never reach or modify a real backend.
const { chromium } = require(process.env.PLAYWRIGHT_PACKAGE || 'playwright');
const fs = require('node:fs');
const path = require('node:path');
const out = path.resolve(__dirname, '../docs/design-review');
fs.mkdirSync(out, { recursive: true });
const incident = {id:'preview',title:'Sample: sensitive document transfer',file_name:'sample-finance.csv',severity:'high',status:'open',username:'Sample analyst',endpoint_name:'Sample workstation',policy_name:'Sensitive records',channel:'managed_transfer',created_at:'2026-10-23T14:00:00Z',is_demo:true};
const overview = {is_demo:true,incidents:24,blocked:18,exposure:6,endpoints:8,healthy_endpoints:7,open_incidents:5,trend:[{date:'Oct 21',count:4,blocked:2},{date:'Oct 22',count:12,blocked:10},{date:'Oct 23',count:8,blocked:6}],recent_incidents:[incident],capabilities:[{name:'Managed transfers',status:'implemented',detail:'Policy checks before controlled destination writes.'},{name:'Folder monitoring',status:'limited',detail:'Observes changes within configured roots.'},{name:'Cloud connectors',status:'planned',detail:'Not available in this release.'}]};
(async()=>{
 const browser=await chromium.launch({headless:true,channel:'msedge'});
 const page=await browser.newPage({viewport:{width:1440,height:1100}});
 const errors=[]; page.on('pageerror', e=>errors.push(e.message));
 await page.route('**/api/**',async route=>{
  const url=new URL(route.request().url());
  let data={items:[],total:0};
  if(url.pathname.endsWith('/auth/login')) data={access_token:'isolated-ui-fixture',user:{id:'preview',username:'Design preview',role:'admin'}};
  if(url.pathname.endsWith('/classification-library')) data={library_revision:1,categories:[{id:'sample',name:'Sample financial data',definitions:[{id:'sample-rule',catalog_id:'SAMPLE-001',name:'Sample payment reference with a long enterprise policy name',description:'Synthetic UI fixture only.',pattern:'[0-9]{4}-[0-9]{4}',validator:'none',context_keywords:['sample'],linked_policy_count:2}]}]};
  if(url.pathname.endsWith('/overview')) data=overview;
  if(url.pathname.endsWith('/incidents')) data={items:[incident],total:1};
  if(url.pathname.endsWith('/analytics')) data={...overview,channels:[],risk_distribution:[],top_users:[],policy_effectiveness:[]};
  await route.fulfill({json:data});
 });
 await page.goto('http://127.0.0.1:5173');
 await page.screenshot({path:path.join(out,'login-light.png'),fullPage:true});
 await page.getByLabel('Username',{exact:true}).fill('preview');
 await page.getByLabel('Password',{exact:true}).fill('isolated-preview');
 await page.getByRole('button',{name:'Sign in to workspace',exact:true}).click();
 await page.getByText('Total incidents',{exact:true}).waitFor();
 await page.screenshot({path:path.join(out,'overview-light.png'),fullPage:true});
 const checks=[];
 for(const colorScheme of ['light','dark']){
  await page.emulateMedia({colorScheme,reducedMotion:'reduce'});
  const toggle=page.getByRole('button',{name:`Switch to ${colorScheme} mode`,exact:true});
  if(await toggle.count()) await toggle.click();
  for(const width of [1440,768,390,320]){
   await page.setViewportSize({width,height:1000});
   await page.screenshot({path:path.join(out,`overview-${colorScheme}-${width}.png`),fullPage:true});
   checks.push({colorScheme,width,...await page.evaluate(()=>({overflow:document.documentElement.scrollWidth>innerWidth,background:getComputedStyle(document.body).backgroundColor,smallText:[...document.querySelectorAll('main p,main small')].filter(e=>e.getBoundingClientRect().width>0&&parseFloat(getComputedStyle(e).fontSize)<12).length}))});
  }
 }
 await page.setViewportSize({width:390,height:1000});
 await page.getByRole('button',{name:'Toggle navigation'}).click();
 const openedFocus=await page.evaluate(()=>document.activeElement?.getAttribute('aria-label'));
 await page.keyboard.press('Shift+Tab');
 const containedFocus=await page.evaluate(()=>!!document.activeElement?.closest('.sidebar'));
 await page.keyboard.press('Escape');
 const restoredFocus=await page.evaluate(()=>document.activeElement?.getAttribute('aria-label'));
 checks.push({keyboard:{openedFocus,containedFocus,restoredFocus}});
 if(openedFocus!=='Close navigation'||!containedFocus||restoredFocus!=='Toggle navigation') throw new Error('Compact navigation focus check failed');
 await page.evaluate(()=>document.documentElement.style.fontSize='200%');
 await page.screenshot({path:path.join(out,'overview-large-text.png'),fullPage:true});
 checks.push({largeTextOverflow:await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth)});
 await page.evaluate(()=>document.documentElement.style.fontSize='');
 await page.setViewportSize({width:1440,height:1100});
 await page.emulateMedia({colorScheme:'light'});
 const lightToggle=page.getByRole('button',{name:'Switch to light mode',exact:true}); if(await lightToggle.count()) await lightToggle.click();
 for(const name of ['Incidents','Classification','Policies','Endpoints','Data Discovery','Analytics','Integrations','Administration']){
  await page.getByRole('navigation',{name:'Main navigation'}).getByRole('button',{name,exact:true}).click();
  await page.screenshot({path:path.join(out,`${name.toLowerCase().replaceAll(' ','-')}.png`),fullPage:true});
 }
 await page.setViewportSize({width:760,height:400});
 await page.locator('.command-trigger-button').click();
 await page.getByRole('dialog',{name:'Quick navigation'}).waitFor();
 const paletteModal=await page.locator('.command-palette-backdrop').evaluate(e=>e.matches(':modal'));
 await page.getByRole('textbox',{name:'Search screens and actions'}).fill('classification');
 await page.screenshot({path:path.join(out,'quick-navigation.png'),fullPage:true});
 await page.keyboard.press('Escape');
 const paletteRestoresFocus=await page.locator('.command-trigger-button').evaluate(e=>e===document.activeElement);
 checks.push({paletteModal,paletteRestoresFocus});
 if(!paletteModal||!paletteRestoresFocus) throw new Error('Palette keyboard regression');
 fs.writeFileSync(path.join(out,'checks.json'),JSON.stringify({fixture:'Synthetic browser-only API responses; no backend writes',checks,errors},null,2));
 console.log(JSON.stringify({checks,errors}));
 await browser.close();
})().catch(e=>{console.error(e);process.exit(1);});

