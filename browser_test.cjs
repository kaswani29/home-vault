const {chromium}=require('playwright'),{spawn}=require('node:child_process'),readline=require('node:readline'),crypto=require('node:crypto');
const assert=require('node:assert/strict');
async function run(){
 let browser;
 const backend=spawn('/opt/homebrew/bin/python3',['-IB','browser_fixture.py'],{stdio:['pipe','pipe','inherit']});
 const lines=readline.createInterface({input:backend.stdout})[Symbol.asyncIterator]();
 try{
  browser=await chromium.launch({executablePath:'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',headless:true,args:['--disable-background-networking','--no-proxy-server']});
  const ctx=await browser.newContext({viewport:{width:390,height:844},extraHTTPHeaders:{'Tailscale-User-Login':'demo','X-Forwarded-For':'100.64.0.2'}});
  const page=await ctx.newPage();
  const dev=await ctx.newCDPSession(page);
  await dev.send('WebAuthn.enable',{enableUI:false});
  await dev.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true,hasPrf:true}});
  page.setDefaultTimeout(7500);
  await page.route('**/*',r=>{const url=new URL(r.request().url());if(url.hostname!=='localhost')return r.abort();return r.continue();});
  const click=async()=>page.locator('#action').click();
  for(const [op,name,len,expected,calls,choice] of [
   ['setup','vault',0,1,0],['add','test',27,1,0],['check','test',0,1,0],['update','test',31,1,0],['revoke','test',0,1,0],
   ['add','work',30,1,0,'login'],['update','work',32,1,0,'login'],['check','work',0,1,0],['share','work',0,1,0],['share','work',0,1,0,'stop'],['revoke','work',0,1,0],
   ['add','quick',30,1,0,'add-share'],['revoke','quick',0,1,0],
   ['add','git-token',31,1,0,'token'],['add','github',30,1,0,'github'],['check','github',0,1,0],
   ['add','xfinity',35,1,1],['update','xfinity',15,0,2],['check','xfinity',0,1,3],['permissions','xfinity',0,1,3,'always'],['permissions','xfinity',0,1,3,'resume'],['permissions','xfinity',0,1,3,'remove'],['agents','xfinity',0,1,3,'hour'],['agents','xfinity',0,1,3,'remove'],['revoke','xfinity',0,1,3]]){
   backend.stdin.write(op+" "+name+"\n");
   const [tag,port,path]=(await lines.next()).value.split(" ");
   assert.equal(tag,"URL");
   const r=await page.goto("http://localhost:"+port+path);
   if(r.status()!==200)throw new Error("form status "+r.status());
   await page.locator('#action:enabled').waitFor({state:'attached'});
   if(op==="setup"){
    await click();
    await page.waitForFunction(()=>document.querySelector("#message").textContent.length>0);
    if((await page.locator('#action').innerText())!=="Verify passkey")throw new Error("Registration did not finish:"+await page.locator('#message').textContent());
   }
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   if(op==="share"){
    if(choice!=="stop"){
     await page.locator('input[name="share"][value="claude"]').check();
     await page.locator('input[name="share"][value="agy"]').check();
     await page.locator("#destination").fill("https://example.invalid/check");
    }else{
     assert.equal(await page.locator("#destination").inputValue(),"https://example.invalid/check");
    }
   }else if(choice==="add-share"){
    await page.locator('input[name="addShare"][value="codex"]').check();
    await page.locator('input[name="addShare"][value="agy"]').check();
    await page.locator("#destination").fill("https://example.invalid/quick");
   }else if(["login","token","github"].includes(choice)){
    if(op==="add" && choice!=="github")await page.locator("#kind").selectOption(choice);
    if(choice!=="token")await page.locator("#username").fill(crypto.randomBytes(8).toString("hex"));
   }else if(choice){
    if(op==="agents"){
      assert(await page.locator("#always").isHidden());
      assert((await page.locator("#scope").innerText()).includes("All chats"));
      await page.locator("#target").selectOption("1");
      assert(await page.locator('input[value="once"]').isVisible());
      assert(await page.locator('input[value="hour"]').isVisible());
      assert(await page.locator('#action').isHidden());
    }else{
      await page.locator("#target").selectOption("1");
      assert(await page.locator('input[value="once"]').isHidden());
      assert(await page.locator('input[value="hour"]').isHidden());
      assert(await page.locator('#action').isHidden());
      if(choice==="hour")await page.locator('#temporary summary').click();
    }
    await page.locator('input[value="'+choice+'"]').check();
   }
   if(len)await page.locator('#password').fill((choice==="github"?"github_pat_":"")+crypto.randomBytes(30).toString('hex').slice(0,len));
   if(choice==="stop")await page.locator("#stopShare").click();else await click();
   await page.waitForFunction(()=>document.querySelector("#message").textContent.includes("close this tab")||document.querySelector("#message").textContent.includes("interrupted")||document.querySelector("#message").textContent.includes("not support")||document.querySelector("#message").textContent.includes("did not complete"));
   const msg=await page.locator('#message').innerText();
   if(!msg.includes("close this tab"))throw new Error(msg);
   const end=(await lines.next()).value;
   assert.equal(end,"END "+expected+" "+calls);
   console.log(op,name,"OK");
  }
 } finally {backend.stdin.end();backend.kill();if(browser)await browser.close();}
}
run().catch(e=>{console.error(e.message.slice(0,250));process.exitCode=1});
