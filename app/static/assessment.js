(()=>{
 const root=document.querySelector('[data-assessment-id]'); if(!root)return;
 const id=root.dataset.assessmentId,bar=document.getElementById('assessment-progress-bar'),msg=document.getElementById('assessment-progress-message'),status=document.getElementById('assessment-status');
 const poll=async()=>{try{const r=await fetch(`/api/v1/assessments/${id}/status`,{credentials:'same-origin'});if(!r.ok)return;const d=await r.json();bar.style.width=`${d.progress}%`;msg.textContent=d.message;status.textContent=d.status;if(!['queued','running'].includes(d.status)){window.location.reload();}}catch(_){msg.textContent='Unable to refresh status. Retrying…';}};
 poll();setInterval(poll,2000);
})();
