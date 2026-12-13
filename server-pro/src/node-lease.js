// Local monotonic lease. No wall-clock timestamp or cached plan authorizes new peers.
// Start at the beginning of a cycle, not at response receipt.
export class NodeLease {
  constructor(clock=()=>performance.now()){
    this.clock=clock;
    this.deadline=null;
  }
  remaining(){
    return this.deadline===null?0:Math.max(0,Math.floor(this.deadline-this.clock()));
  }
  expired(){return this.remaining()===0;}
  invalidate(){this.deadline=null;}
  begin(){
    const start=this.clock();
    if(!Number.isFinite(start)||start<0)throw new Error('Invalid clock');
    const deadline=Math.min(this.deadline??Infinity,start+120000);
    const timeout=max=>{
      const remaining=Math.floor(deadline-this.clock());
      if(remaining<=0)throw new Error('Lease deadline exceeded');
      return Math.max(1,Math.min(max,remaining));
    };
    return {start,deadline,timeout};
  }
  confirm(cycle,seconds){
    if(seconds!==120||this.clock()>=cycle.deadline)throw new Error('Lease confirmation expired');
    this.deadline=cycle.start+seconds*1000;
  }
}
