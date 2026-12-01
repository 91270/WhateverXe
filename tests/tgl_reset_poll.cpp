#include "kern_tgl_reset_poll.hpp"
#include <cassert>
#include <cstdio>
#include <vector>
#include <utility>

struct IO {
    uint32_t mask, status, scratch;
    unsigned recoveryAt=0, ackAt=0, delays=0, reads=0;
    bool frozenClock=false;
    uint64_t tickNs=10000;
    std::vector<std::pair<uint32_t,uint32_t>> writes;
    uint32_t read(uint32_t reg) {
        ++reads;
        if(reg==0x941c)return status;
        assert(reg==0xcec4);return scratch;
    }
    void write(uint32_t reg,uint32_t value) {
        writes.emplace_back(reg,value);
        if(reg==0xcec4)scratch=value;
    }
    uint64_t now(){return frozenClock?0:tickNs*delays;}
    void delay(){
        ++delays;
        if(recoveryAt&&delays==recoveryAt){status=mask;scratch=0x21;}
        if(ackAt&&delays==ackAt)status&=~mask;
    }
    void checkFailure()const{
        assert(!writes.empty()&&writes.back()==std::make_pair(0x4a08U,0x40000U));
        assert(delays<=200);
    }
    void checkNoScratchWrites()const{
        for(auto p:writes)assert(p.first!=0x4100&&p.first!=0x4104&&p.first!=0xcec4);
    }
};
int main(){
    for(uint32_t mask:{2U,4U,0x20U,0x80U,0x2000U}){
        for(unsigned ack:{1U,2U,200U,0U}){
            IO io{mask,mask|0x40000000U,0x21};
            io.ackAt=ack;io.frozenClock=!ack;
            assert(TGLResetPoll::wait(io,mask)==(ack!=0));
            assert(io.delays==(ack?ack:200));
            assert(io.writes.size()==(ack?3:4));
            assert(io.writes[0]==std::make_pair(0x4100U,0xf0f0b1b1U));
            assert(io.writes[1]==std::make_pair(0x4104U,0xf0f0b2b2U));
            assert(io.writes[2]==std::make_pair(0xcec4U,0x20U));
            assert(io.status&0x40000000U);
            if(!ack)io.checkFailure();
        }
        // An unrelated pending domain is not a reason to delay a valid ACK.
        IO immediate{mask,0x40000000U,0x20};
        assert(TGLResetPoll::wait(immediate,mask));
        assert(immediate.reads==2&&immediate.delays==0&&immediate.writes.empty());
        // A slow/overscheduled delay can reach the elapsed-time bound before
        // the iteration cap. Exercise the independent wall-clock condition.
        IO elapsed{mask,mask,0x20};elapsed.tickNs=250000;
        assert(!TGLResetPoll::wait(elapsed,mask));
        assert(elapsed.delays==8&&elapsed.reads==18);
        assert(elapsed.writes.size()==1);elapsed.checkFailure();elapsed.checkNoScratchWrites();
        // An acknowledged sample exactly at the existing time boundary still
        // follows the native success continuation, before testing timeout.
        IO atDeadline{mask,mask,0x20};atDeadline.tickNs=250000;atDeadline.ackAt=8;
        assert(TGLResetPoll::wait(atDeadline,mask));
        assert(atDeadline.delays==8&&atDeadline.reads==18&&atDeadline.writes.empty());
        // A failed read must not turn inaccessible scratch into a write.
        for(auto pair:{std::make_pair(UINT32_MAX,UINT32_MAX),
                       std::make_pair(UINT32_MAX,0x21U),
                       std::make_pair(0U,UINT32_MAX)}){
            IO io{mask,pair.first,pair.second};
            assert(!TGLResetPoll::wait(io,mask));io.checkFailure();io.checkNoScratchWrites();
        }
        // Transient invalid readbacks are not an ACK, but may recover.
        IO io{mask,UINT32_MAX,UINT32_MAX};
        io.recoveryAt=2;io.ackAt=4;
        assert(TGLResetPoll::wait(io,mask));assert(io.delays==4);
        assert(io.writes.size()==3&&io.writes[2].second==0x20);
    }
    for(uint32_t mask:{0U,1U,3U,0x100U,0x40000000U,UINT32_MAX}){
        IO io{mask,0,0x21};
        assert(!TGLResetPoll::wait(io,mask));io.checkFailure();io.checkNoScratchWrites();
        assert(io.reads==0&&io.delays==0);
    }
    puts("PASS reset poll: 5 native masks, 20 ACK/timeout cases, 15 immediate/elapsed/deadline cases, 15 inaccessible-read cases, 5 transient recoveries, 6 invalid domains");
}
