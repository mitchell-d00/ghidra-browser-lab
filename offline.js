/* Readiness is acknowledged by the activated worker for this particular build. */
(function(){
 'use strict';
 const status=document.getElementById('offlineStatus'),revision=document.documentElement.dataset.offlineRevision;
 if(document.documentElement.dataset.offlineCache!=='true'||location.protocol==='file:')return;
 if(!('serviceWorker'in navigator)){status.textContent='Offline cache is unavailable in this browser. Use the full standalone HTML.';return;}
 const expected='ghidra-lab-'+revision;let registration,checking=false,ready=false;
 status.textContent='Preparing offline app cache…';
 async function check(){
  if(checking||!registration?.active||registration.active.state!=='activated')return;checking=true;
  try{const reply=await new Promise((resolve,reject)=>{const channel=new MessageChannel(),timer=setTimeout(()=>{channel.port1.close();reject(Error('Waiting for this build’s offline worker'));},2500);channel.port1.onmessage=event=>{clearTimeout(timer);channel.port1.close();resolve(event.data);};registration.active.postMessage({type:'OFFLINE_STATUS',expected},[channel.port2]);});
   if(reply.ready&&reply.cache===expected){ready=true;status.textContent='Offline app cache ready for this build. Export investigations as backups.';status.dataset.readyRevision=revision;}
  }catch{/* An older worker may not understand the current build protocol. */}finally{checking=false;if(!ready)setTimeout(check,1000);}
 }
 function watch(worker){if(!worker)return;worker.addEventListener('statechange',()=>{if(worker.state==='activated')check();else if(worker.state==='redundant'&&!ready)status.textContent='Offline app cache unavailable: an update did not finish. Stay online or use the full standalone HTML.';});}
 navigator.serviceWorker.addEventListener('message',event=>{const data=event.data;if(data?.cache!==expected)return;if(data.type==='OFFLINE_PROGRESS'&&!ready)status.textContent=`Caching offline assets ${data.done}/${data.total}…`;if(data.type==='OFFLINE_READY')check();});
 navigator.serviceWorker.addEventListener('controllerchange',check);
 navigator.serviceWorker.register('./service-worker.js').then(value=>{registration=value;watch(value.installing);watch(value.waiting);value.addEventListener('updatefound',()=>watch(value.installing));return navigator.serviceWorker.ready;}).then(()=>check()).catch(error=>{status.textContent='Offline app cache unavailable: '+error.message+'. Use the full standalone HTML.';});
})();
