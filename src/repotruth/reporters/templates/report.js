(function(){
var q=document.getElementById("q"),sev=document.getElementById("f-sev"),st=document.getElementById("f-status"),
cnt=document.getElementById("count"),items=Array.prototype.slice.call(document.querySelectorAll("details.finding"));
function apply(){var t=q.value.toLowerCase(),n=0;
items.forEach(function(el){var ok=(!sev.value||el.dataset.severity===sev.value)&&(!st.value||el.dataset.status===st.value)&&
(!t||el.dataset.search.indexOf(t)!==-1);el.hidden=!ok;if(ok)n++;});cnt.textContent=n+" of "+items.length+" shown";}
[q,sev,st].forEach(function(e){e.addEventListener("input",apply);});
document.getElementById("expand").addEventListener("click",function(){items.forEach(function(e){if(!e.hidden)e.open=true;});});
document.getElementById("collapse").addEventListener("click",function(){items.forEach(function(e){e.open=false;});});
apply();})();
