#include "fd_shred_qos.h"

#define SLOT_CNT (2048UL)

static uchar mem[ sizeof(fd_shred_qos_t)+(SLOT_CNT+2UL)*sizeof(fd_shred_qos_slot_t) ] __attribute__((aligned(64)));

static void
push( fd_shred_qos_t * qos,
      uint             cls,
      uint             ip4,
      uint             id ) {
  fd_shred_qos_slot_t * slot = fd_shred_qos_stage( qos );
  slot->src_ip4 = ip4;
  slot->nonce   = id;
  fd_shred_qos_push( qos, cls );
}

static uint
pop( fd_shred_qos_t * qos ) {
  fd_shred_qos_slot_t * slot = fd_shred_qos_pop( qos );
  if( !slot ) return UINT_MAX;
  uint id = slot->nonce;
  fd_shred_qos_release( qos, slot );
  return id;
}

static void
test_order( void ) {
  fd_shred_qos_t * qos = fd_shred_qos_new( mem, SLOT_CNT, 1UL, 1.0 );
  FD_TEST( pop( qos )==UINT_MAX && fd_shred_qos_first( qos )==FD_SHRED_QOS_CLASS_NONE );
  for( uint cls=FD_SHRED_QOS_CLASS_CNT; cls--; ) for( uint i=0U; i<2U; i++ ) push( qos, cls, 1U, 10U*cls+i );
  for( uint cls=0U; cls<FD_SHRED_QOS_CLASS_CNT; cls++ ) {
    int lifo = cls>=FD_SHRED_QOS_FAIR;
    FD_TEST( fd_shred_qos_first( qos )==cls );
    FD_TEST( pop( qos )==10U*cls+(uint)lifo  );
    FD_TEST( pop( qos )==10U*cls+(uint)!lifo );
  }
  FD_TEST( pop( qos )==UINT_MAX );
}

static void
test_fair( void ) {
  fd_shred_qos_t * qos = fd_shred_qos_new( mem, SLOT_CNT, 2UL, 1.0 );
  for( uint i=0U; i<10000U; i++ ) push( qos, FD_SHRED_QOS_CLASS_OTHER, 1U, 0U );
  for( uint i=2U; i<10U;    i++ ) push( qos, FD_SHRED_QOS_CLASS_OTHER, i,  i  );
  for( uint i=0U; i<10000U; i++ ) push( qos, FD_SHRED_QOS_CLASS_OTHER, 1U, 0U );
  FD_TEST( qos->cls_cnt[ FD_SHRED_QOS_CLASS_OTHER ]==FD_SHRED_QOS_FAIR_MAX );
  uint seen = 0U;
  for( ulong i=0UL; i<2UL*FD_SHRED_QOS_FLOW_CNT; i++ ) seen |= 1U<<pop( qos );
  FD_TEST( ( seen&0x3fcU )==0x3fcU );
}

static void
test_overflow( void ) {
  /* Drops the last class first, then the oldest */
  fd_shred_qos_t * qos = fd_shred_qos_new( mem, SLOT_CNT, 3UL, 1.0 );
  for( uint i=0U; i<FD_SHRED_QOS_FAIR_MAX; i++ ) push( qos, FD_SHRED_QOS_CLASS_OTHER, i+1U, 0U );
  for( uint i=0U; i<SLOT_CNT+100U;         i++ ) push( qos, FD_SHRED_QOS_CLASS_STAKED, 1U, i );
  FD_TEST( !qos->cls_cnt[ FD_SHRED_QOS_CLASS_OTHER ] );
  FD_TEST( qos->metrics.drop_cnt[ FD_SHRED_QOS_CLASS_OTHER ]==FD_SHRED_QOS_FAIR_MAX );
  ulong cnt = qos->cls_cnt[ FD_SHRED_QOS_CLASS_STAKED ];
  FD_TEST( cnt>=SLOT_CNT && cnt+qos->metrics.drop_cnt[ FD_SHRED_QOS_CLASS_STAKED ]==SLOT_CNT+100UL );
  for( ulong i=cnt; i; i-- ) FD_TEST( pop( qos )==SLOT_CNT+100UL-i );

  for( uint i=0U; i<SLOT_CNT;  i++ ) push( qos, FD_SHRED_QOS_CLASS_FAST,    1U, i );
  for( uint i=0U; i<SLOT_CNT;  i++ ) push( qos, FD_SHRED_QOS_CLASS_DEMOTED, i,  i );
  FD_TEST( qos->cls_cnt[ FD_SHRED_QOS_CLASS_FAST ]==SLOT_CNT );
}

static void
test_sources( void ) {
  fd_shred_qos_t * qos = fd_shred_qos_new( mem, SLOT_CNT, 4UL, 1.0 );
  FD_TEST( !fd_shred_qos_is_known( qos, 0U ) && !fd_shred_qos_is_known( qos, 5U ) );
  fd_shred_qos_known_reset( qos, 1000UL );
  for( uint i=0U; i<=1000U; i++ ) { fd_shred_qos_known_insert( qos, 7U*i ); fd_shred_qos_known_insert( qos, 7U*i ); }
  FD_TEST( qos->known_cnt==1000UL );
  for( uint i=1U; i<=7000U; i++ ) FD_TEST( fd_shred_qos_is_known( qos, i )==!( i%7U ) );
  fd_shred_qos_known_reset( qos, 0UL );
  FD_TEST( !fd_shred_qos_is_known( qos, 7U ) );
  for( uint i=1U; i<1000U; i++ ) fd_shred_qos_known_insert( qos, i ); /* too many */
  FD_TEST( !fd_shred_qos_is_known( qos, 5000U ) );

  long now = 100L;
  FD_TEST( !fd_shred_qos_is_demoted( qos, 9U, now ) );
  fd_shred_qos_demote( qos, 9U, now );
  fd_shred_qos_demote( qos, 9U, now );
  FD_TEST( qos->metrics.demote_cnt==1UL );
  FD_TEST(  fd_shred_qos_is_demoted( qos, 9U,  now+FD_SHRED_QOS_DEMOTED_NS-1L ) );
  FD_TEST( !fd_shred_qos_is_demoted( qos, 9U,  now+FD_SHRED_QOS_DEMOTED_NS    ) );
  FD_TEST( !fd_shred_qos_is_demoted( qos, 10U, now ) );

  /* A cluster worth of sources fits */
  for( uint i=1U; i<=1000U; i++ ) fd_shred_qos_demote( qos, i, now );
  for( uint i=1U; i<=1000U; i++ ) FD_TEST( fd_shred_qos_is_demoted( qos, i, now ) );
}

static void
test_random( void ) {
  fd_shred_qos_t * qos = fd_shred_qos_new( mem, 64UL, 5UL, 1.0 );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1U, 0UL ) );
  ulong push_cnt = 0UL;
  ulong pop_cnt  = 0UL;
  for( ulong i=0UL; i<10000000UL; i++ ) {
    uint r = fd_rng_uint( rng );
    if( r&1U ) { push( qos, (r>>8)%FD_SHRED_QOS_CLASS_CNT, fd_rng_uint_roll( rng, 200U ), 0U ); push_cnt++; }
    else {
      uint first = fd_shred_qos_first( qos );
      fd_shred_qos_slot_t * slot = fd_shred_qos_pop( qos );
      FD_TEST( !!slot==( first!=FD_SHRED_QOS_CLASS_NONE ) );
      if( !slot ) continue;
      FD_TEST( slot->cls==first );
      if( first<FD_SHRED_QOS_FAIR && (r&2U) ) fd_shred_qos_requeue( qos, slot, FD_SHRED_QOS_CLASS_DEMOTED );
      else { fd_shred_qos_release( qos, slot ); pop_cnt++; }
    }
  }
  ulong drop_cnt = 0UL;
  for( ulong i=0UL; i<FD_SHRED_QOS_CLASS_CNT; i++ ) drop_cnt += qos->metrics.drop_cnt[ i ];
  FD_TEST( push_cnt==pop_cnt+drop_cnt+fd_shred_qos_cnt( qos ) );
  while( pop( qos )!=UINT_MAX );
  ulong free_cnt = 0UL;
  for( uint i=qos->free; i!=UINT_MAX; i=qos->slot[ i ].next ) free_cnt++;
  FD_TEST( free_cnt==65UL ); /* all but the staged one */
  fd_rng_delete( fd_rng_leave( rng ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( fd_shred_qos_footprint( SLOT_CNT )==sizeof(mem) );
  FD_TEST( !fd_shred_qos_footprint( 0UL ) );
  test_order();
  test_fair();
  test_overflow();
  test_sources();
  test_random();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
