#include "fd_shred_tile.c"

static fd_shred_ctx_t ctx;
static fd_shredder_t  shredder;

static void
request( fd_stem_context_t * stem,
         uint                ip4,
         ushort              port,
         ulong               type,
         int                 full ) {
  ulong sig            = fd_adminctl_shred_dest_sig( ip4, port, type );
  ulong out_idx        = ctx.admin_out_idx;
  ulong ack_seq        = stem->seqs[ out_idx ];
  ulong req_seq        = ack_seq+42UL;
  ulong leader_cnt     = ctx.adtl_dests_leader_cnt;
  ulong retransmit_cnt = ctx.adtl_dests_retransmit_cnt;

  FD_TEST( !before_frag( &ctx, 0UL, req_seq, sig ) );
  during_frag( &ctx, 0UL, req_seq, sig, 0UL, 0UL, 0UL );
  FD_TEST( ctx.adtl_dests_leader_cnt==leader_cnt && ctx.adtl_dests_retransmit_cnt==retransmit_cnt );
  FD_TEST( stem->seqs[ out_idx ]==ack_seq );
  after_frag( &ctx, 0UL, req_seq, sig, 0UL, 0UL, 0UL, stem );

  fd_frag_meta_t const * ack = stem->mcaches[ out_idx ] + fd_mcache_line_idx( ack_seq, stem->depths[ out_idx ] );
  FD_TEST( stem->seqs[ out_idx ]==ack_seq+1UL && ack->seq==ack_seq );
  FD_TEST( ack->sig==(full ? FD_ADD_SHRED_DEST_RESULT_FULL : FD_ADMINCTL_RESULT_SUCCESS) );
  FD_TEST( !ack->chunk && !ack->sz && !ack->ctl );
}

#define NET_IN     1UL
#define EPOCH_IN   2UL
#define SHRED_OUT  2UL
#define SLOT_MAX   64UL
#define SLOT_CNT   1000UL
#define REPAIR_SLOT 9UL /* rx sends these as repair responses with a nonce */
#define SHRED_VER  ((ushort)1)
#define LEADER_IP  FD_IP4_ADDR( 10, 0, 0, 1 )
#define PEER_IP    FD_IP4_ADDR( 10, 0, 0, 2 )
#define UNKNOWN_IP FD_IP4_ADDR( 10, 0, 0, 3 )

static fd_stake_ci_t    stake_ci;
static fd_fec_set_t     fec_sets[ 64 ];
static uchar            resolver_mem[ 1UL<<22 ] __attribute__((aligned(FD_FEC_RESOLVER_ALIGN)));
static uchar            qos_mem[ 1UL<<21 ] __attribute__((aligned(64)));
static uchar            epoch_msg_mem[ FD_EPOCH_INFO_MAX_MSG_SZ ] __attribute__((aligned(8)));
static uchar            metrics_mem[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
static uchar            out_mem[ 2 ][ 1UL<<20 ] __attribute__((aligned(128)));
static fd_keyswitch_t   keyswitch;
static uchar            leader_private[ 32 ];
static fd_pubkey_t      leader;
static fd_pubkey_t      peer;
static fd_sha512_t      sha512[1];

/* stakes starts a new epoch, with almost all stake on leader */

static void
stakes( fd_stem_context_t * stem,
        ulong               epoch,
        fd_pubkey_t const * self ) {
  fd_epoch_info_msg_t * msg = fd_type_pun( epoch_msg_mem );
  memset( msg, 0, sizeof(fd_epoch_info_msg_t) );
  msg->epoch           = epoch;
  msg->start_slot      = epoch*SLOT_CNT;
  msg->slot_cnt        = SLOT_CNT;
  msg->staked_vote_cnt = self ? 3UL : 2UL;
  msg->features.geo_aware_leader_schedule = FD_FEATURE_DISABLED;
  fd_vote_stake_weight_t * votes = fd_epoch_info_msg_stake_weights( msg );
  fd_pubkey_t const *      ids[ 3 ] = { &leader, &peer, self };
  for( ulong i=0UL; i<msg->staked_vote_cnt; i++ ) {
    votes[ i ].vote_key = *ids[ i ];
    votes[ i ].id_key   = *ids[ i ];
    votes[ i ].stake    = i ? 3UL-i : 1UL<<50;
  }
  static fd_stake_weight_t weights[ MAX_STAKE_WEIGHTS ];
  msg->staked_id_cnt = compute_id_weights_from_vote_weights( weights, votes, msg->staked_vote_cnt );
  fd_memcpy( fd_epoch_info_msg_id_weights( msg ), weights, msg->staked_id_cnt*sizeof(fd_stake_weight_t) );
  fd_stake_ci_epoch_msg_init( ctx.stake_ci, msg );
  after_frag( &ctx, EPOCH_IN, 0UL, 0UL, 0UL, 0UL, 0UL, stem );
}

/* rx receives a shred and returns its class */

static uint
rx( fd_stem_context_t * stem,
    ulong               slot,
    uint                fec_set_idx,
    uint                src_ip4,
    int                 valid ) {
  ulong proto = DST_PROTO_SHRED;
  if( slot==REPAIR_SLOT ) proto = DST_PROTO_REPAIR;
  fd_shred_qos_slot_t * s     = fd_shred_qos_stage( ctx.qos );
  fd_shred_t *          shred = (fd_shred_t *)s->buf;
  memset( s->buf, 0, sizeof(s->buf) );
  shred->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, (uchar)(FD_SHRED_MERKLE_LAYER_CNT-1UL) );
  shred->slot            = slot;
  shred->idx             = fec_set_idx;
  shred->fec_set_idx     = fec_set_idx;
  shred->version         = SHRED_VER;
  shred->data.parent_off = (ushort)1;
  shred->data.size       = (ushort)FD_SHRED_DATA_HEADER_SZ;
  fd_bmtree_node_t root[1];
  FD_TEST( fd_shred_merkle_root( shred, ctx.bmtree_mem, root ) );
  fd_ed25519_sign( shred->signature, root->hash, FD_SHRED_MERKLE_ROOT_SZ, leader.uc, leader_private, sha512 );
  if( !valid ) shred->signature[ 0 ] ^= 1;
  s->sz      = (ushort)fd_shred_sz( shred );
  if( proto==DST_PROTO_REPAIR ) {
    FD_STORE( uint, s->buf+s->sz, fd_rnonce_ss_compute( ctx.repair_nonce_ss, 1, slot, shred->idx, fd_log_wallclock() ) );
    s->sz = (ushort)( s->sz+sizeof(uint) );
  }
  s->src_ip4 = src_ip4;

  ulong before[ FD_SHRED_QOS_CLASS_CNT ];
  memcpy( before, ctx.qos->metrics.rx_cnt, sizeof(before) );
  after_frag( &ctx, NET_IN, 0UL, fd_disco_netmux_sig( src_ip4, 0, src_ip4, proto, 42UL ), 0UL, 0UL, 0UL, stem );
  uint cls = 0U;
  while( cls<FD_SHRED_QOS_CLASS_CNT && ctx.qos->metrics.rx_cnt[ cls ]==before[ cls ] ) cls++;
  return cls;
}

static int
poll( fd_stem_context_t * stem ) {
  int poll_in = 1;
  int busy    = 0;
  after_credit( &ctx, stem, &poll_in, &busy );
  FD_TEST( poll_in==!busy );
  return busy;
}

static void
test_qos( fd_stem_context_t * stem ) {
  ulong const * res      = ctx.metrics->shred_processing_result;
  ulong const * rejected = res+FD_METRICS_ENUM_SHRED_PROCESS_RESULT_V_REJECTED_IDX;
  ulong const * accepted = res+FD_METRICS_ENUM_SHRED_PROCESS_RESULT_V_ACCEPTED_IDX;
  stakes( stem, 0UL, ctx.identity_key );
  fd_stake_ci_dest_update( ctx.stake_ci, &leader, LEADER_IP, 8003 );
  fd_stake_ci_dest_update( ctx.stake_ci, &peer,   PEER_IP,   8003 );
  ctx.qos_stale = 1;
  during_housekeeping( &ctx );
  FD_TEST( !ctx.qos_stale && ctx.staked );

  /* Idle: processed right away */
  stem->caught_up = 1;
  FD_TEST( rx( stem, 5UL,  0U, LEADER_IP,  1 )==FD_SHRED_QOS_CLASS_LEADER );
  FD_TEST( rx( stem, 5UL, 32U, PEER_IP,    1 )==FD_SHRED_QOS_CLASS_STAKED );
  FD_TEST( rx( stem, 5UL, 64U, UNKNOWN_IP, 1 )==FD_SHRED_QOS_CLASS_OTHER  );
  FD_TEST( rx( stem, 5UL, 64U, PEER_IP,    1 )==FD_SHRED_QOS_CLASS_FAST   );
  FD_TEST( rx( stem, 5UL, 64U, UNKNOWN_IP, 1 )==FD_SHRED_QOS_CLASS_CHEAP  );
  FD_TEST( *accepted==3UL && !fd_shred_qos_cnt( ctx.qos ) );

  /* Busy: queued by class */
  stem->caught_up = 0;
  for( uint i=0U; i<10U; i++ ) FD_TEST( rx( stem, 6UL, 32U*i, UNKNOWN_IP, 0 )==FD_SHRED_QOS_CLASS_OTHER );
  FD_TEST( rx( stem, 6UL, 320U, PEER_IP,   1 )==FD_SHRED_QOS_CLASS_STAKED );
  FD_TEST( rx( stem, 6UL, 352U, LEADER_IP, 1 )==FD_SHRED_QOS_CLASS_LEADER );
  FD_TEST( *accepted==3UL && *rejected==0UL && fd_shred_qos_cnt( ctx.qos )==12UL );
  FD_TEST( !poll( stem ) );
  stem->caught_up = 1;
  FD_TEST( poll( stem ) && !ctx.qos->cls_cnt[ FD_SHRED_QOS_CLASS_LEADER ] && *accepted==4UL );
  FD_TEST( poll( stem ) && !ctx.qos->cls_cnt[ FD_SHRED_QOS_CLASS_STAKED ] && *accepted==5UL );
  for( ulong i=1UL; i<=10UL; i++ ) FD_TEST( poll( stem ) && *rejected==i );
  FD_TEST( !poll( stem ) );
  FD_TEST( !ctx.qos->metrics.demote_cnt );

  /* Never caught up */
  stem->caught_up = 0;
  for( uint i=0U; i<QOS_RX_BURST; i++ ) { FD_TEST( !poll( stem ) ); rx( stem, 6UL, 32U*i, UNKNOWN_IP, 0 ); }
  FD_TEST( poll( stem ) && !poll( stem ) );
  ulong poll_cnt = 1UL;
  while( !poll( stem ) ) poll_cnt++;
  FD_TEST( poll_cnt<=QOS_POLL_MAX );
  stem->caught_up = 1;
  while( poll( stem ) );

  /* Demotion, including what is queued */
  stem->caught_up = 0;
  FD_TEST( rx( stem, 7UL,  0U, PEER_IP, 0 )==FD_SHRED_QOS_CLASS_STAKED );
  FD_TEST( rx( stem, 7UL, 32U, PEER_IP, 1 )==FD_SHRED_QOS_CLASS_STAKED );
  stem->caught_up = 1;
  FD_TEST( poll( stem ) && ctx.qos->metrics.demote_cnt==1UL );
  FD_TEST( ctx.qos->cls_cnt[ FD_SHRED_QOS_CLASS_STAKED ]==1UL );
  FD_TEST( poll( stem ) && !poll( stem ) && *accepted==6UL );
  FD_TEST( rx( stem, 7UL, 64U, PEER_IP,   1 )==FD_SHRED_QOS_CLASS_DEMOTED );
  FD_TEST( rx( stem, 7UL, 64U, PEER_IP,   1 )==FD_SHRED_QOS_CLASS_CHEAP   );
  FD_TEST( rx( stem, 7UL, 96U, LEADER_IP, 1 )==FD_SHRED_QOS_CLASS_LEADER  );
  FD_TEST( *accepted==8UL );

  /* Repair responses are demoted separately */
  FD_TEST( rx( stem, REPAIR_SLOT,  0U, PEER_IP, 1 )==FD_SHRED_QOS_CLASS_FAST    );
  FD_TEST( rx( stem, REPAIR_SLOT, 32U, PEER_IP, 0 )==FD_SHRED_QOS_CLASS_FAST    );
  FD_TEST( rx( stem, REPAIR_SLOT, 64U, PEER_IP, 1 )==FD_SHRED_QOS_CLASS_DEMOTED );

  /* Hints past slot_max are only verified if unstaked */
  ulong seq = stem->seqs[ SHRED_OUT ];
  FD_TEST( rx( stem, 100UL, 0U, LEADER_IP, 1 )==FD_SHRED_QOS_CLASS_NONE );
  FD_TEST( stem->seqs[ SHRED_OUT ]==seq && !ctx.future_slot );
  stakes( stem, 1UL, NULL );
  FD_TEST( !ctx.staked );
  FD_TEST( rx( stem, 100UL, 0U, UNKNOWN_IP, 0 )==FD_SHRED_QOS_CLASS_OTHER );
  FD_TEST( stem->seqs[ SHRED_OUT ]==seq && !ctx.future_slot );
  FD_TEST( rx( stem, 100UL, 0U, LEADER_IP,  1 )==FD_SHRED_QOS_CLASS_LEADER );
  FD_TEST( stem->seqs[ SHRED_OUT ]==seq+1UL && ctx.future_slot==100UL );
  FD_TEST( rx( stem, 100UL, 0U, LEADER_IP,  1 )==FD_SHRED_QOS_CLASS_NONE );
}

static void
test_net( void ) {
  static fd_frag_meta_t mcache[ 2 ][ 1024 ];
  fd_frag_meta_t * mcaches [ 3 ] = { NULL, mcache[ 0 ], mcache[ 1 ] };
  ulong            seqs    [ 3 ] = { 0UL, 0UL, 0UL };
  ulong            depths  [ 3 ] = { 0UL, 1024UL, 1024UL };
  int              reliable[ 3 ] = { 0, 0, 0 };
  ulong            credits [ 3 ] = { 0UL, 1024UL, 1024UL };
  ulong            min_credits   = 1024UL;
  fd_stem_context_t stem = { .mcaches=mcaches, .seqs=seqs, .depths=depths, .out_reliable=reliable,
                             .cr_avail=credits, .min_cr_avail=&min_credits, .cr_decrement_amount=1UL };

  fd_metrics_register( (ulong *)fd_metrics_new( metrics_mem, 0UL ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( sha512 ) ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ctx.sha512 ) ) );
  memset( leader_private, 0x11, 32UL );
  fd_ed25519_public_from_private( leader.uc, leader_private, sha512 );
  memset( peer.uc, 0xBB, 32UL );
  memset( ctx.identity_key->uc, 0xAA, 32UL );

  double tick_per_ns = fd_tempo_tick_per_ns( NULL );
  FD_TEST( fd_fec_resolver_footprint( 32UL, 1UL, 1UL, 64UL )<=sizeof(resolver_mem) );
  FD_TEST( fd_shred_qos_footprint( 256UL )<=sizeof(qos_mem) );
  ctx.resolver  = fd_fec_resolver_join( fd_fec_resolver_new( resolver_mem, 32UL, 1UL, 1UL, 64UL, SLOT_MAX, fec_sets, 1UL ) );
  ctx.qos       = fd_shred_qos_new( qos_mem, 256UL, 1UL, tick_per_ns );
  ctx.stake_ci  = fd_stake_ci_join( fd_stake_ci_new( &stake_ci, ctx.identity_key, 1UL ) );
  ctx.keyswitch = fd_keyswitch_join( fd_keyswitch_new( &keyswitch, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.resolver && ctx.stake_ci && ctx.keyswitch );
  fd_shredder_set_shred_version    ( ctx.shredder, SHRED_VER );
  fd_fec_resolver_set_shred_version( ctx.resolver, SHRED_VER );
  fd_histf_join( fd_metrics_histf_new_ns( ctx.metrics->add_shred_timing, FD_MHIST_EDGES_NS( SHRED, ADD_SHRED_DURATION_NANOS ) ) );
  ctx.in_kind[ NET_IN   ]   = IN_KIND_NET;
  ctx.in_kind[ EPOCH_IN ]   = IN_KIND_EPOCH;
  ctx.shred_out_idx         = SHRED_OUT;
  ctx.net_out_mem           = (fd_wksp_t *)out_mem[ 0 ];
  ctx.net_out_wmark         = 1000UL;
  ctx.shred_out_mem         = (fd_wksp_t *)out_mem[ 1 ];
  ctx.shred_out_wmark       = 1000UL;
  ctx.slot_max              = SLOT_MAX;
  ctx.current_max_shred_idx = 32768UL;
  ctx.next_max_shred_idx_start_slot = ULONG_MAX;
  ctx.adtl_dests_retransmit_cnt     = 0UL;
  test_qos( &stem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_frag_meta_t   mcache[ 8 ];
  fd_frag_meta_t * mcaches [ 2 ] = { NULL, mcache };
  ulong            seqs    [ 2 ] = { 0UL, 0UL };
  ulong            depths  [ 2 ] = { 0UL, 8UL };
  int              reliable[ 2 ] = { 0, 1 };
  ulong            credits [ 2 ] = { 0UL, 8UL };
  ulong            min_credits   = 8UL;
  fd_stem_context_t stem = { .mcaches=mcaches, .seqs=seqs, .depths=depths, .out_reliable=reliable,
                             .cr_avail=credits, .min_cr_avail=&min_credits, .cr_decrement_amount=1UL };
  ctx.in_kind[ 0 ]  = IN_KIND_ADMIN;
  ctx.admin_out_idx = 1UL;
  ctx.shredder      = &shredder; /* Unknown shred version must not stall a request. */

  uint  ip4        = FD_IP4_ADDR( 192, 0, 2, 1 );
  uint  other_ip4  = FD_IP4_ADDR( 192, 0, 2, 2 );
  ulong leader     = FD_ADMINCTL_SHRED_DEST_TYPE_LEADER;
  ulong retransmit = FD_ADMINCTL_SHRED_DEST_TYPE_RETRANSMIT;
  ulong both       = leader | retransmit;

  request( &stem, other_ip4, 8001, retransmit, 0 );
  FD_TEST( !ctx.adtl_dests_leader_cnt && ctx.adtl_dests_retransmit_cnt==1UL );
  FD_TEST( ctx.adtl_dests_retransmit[ 0 ].ip4==other_ip4 && ctx.adtl_dests_retransmit[ 0 ].port==8001 );
  fd_shredder_set_shred_version( ctx.shredder, 1 );
  request( &stem, ip4, 8001, both, 0 );
  request( &stem, ip4, 8001, both, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==1UL && ctx.adtl_dests_retransmit_cnt==2UL );
  FD_TEST( ctx.adtl_dests_leader    [ 0 ].ip4==ip4 && ctx.adtl_dests_leader    [ 0 ].port==8001 );
  FD_TEST( ctx.adtl_dests_retransmit[ 1 ].ip4==ip4 && ctx.adtl_dests_retransmit[ 1 ].port==8001 );
  request( &stem, ip4,       8002, leader, 0 );
  request( &stem, other_ip4, 8001, leader, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==3UL && ctx.adtl_dests_retransmit_cnt==2UL );
  FD_TEST( ctx.adtl_dests_leader[ 1 ].ip4==ip4       && ctx.adtl_dests_leader[ 1 ].port==8002 );
  FD_TEST( ctx.adtl_dests_leader[ 2 ].ip4==other_ip4 && ctx.adtl_dests_leader[ 2 ].port==8001 );

  /* Either full stream rejects the whole request.  A match in a full
     list needs no slot, so the other stream can still add it. */
  ctx.adtl_dests_leader_cnt = FD_TOPO_ADTL_DESTS_MAX;
  request( &stem, ip4, 8003, both, 1 );
  FD_TEST( ctx.adtl_dests_leader_cnt==FD_TOPO_ADTL_DESTS_MAX && ctx.adtl_dests_retransmit_cnt==2UL );
  request( &stem, ip4, 8002, both, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==FD_TOPO_ADTL_DESTS_MAX && ctx.adtl_dests_retransmit_cnt==3UL );
  FD_TEST( ctx.adtl_dests_retransmit[ 2 ].ip4==ip4 && ctx.adtl_dests_retransmit[ 2 ].port==8002 );
  ctx.adtl_dests_leader_cnt     = 3UL;
  ctx.adtl_dests_retransmit_cnt = FD_TOPO_ADTL_DESTS_MAX;
  request( &stem, ip4, 8003, both, 1 );
  FD_TEST( ctx.adtl_dests_leader_cnt==3UL && ctx.adtl_dests_retransmit_cnt==FD_TOPO_ADTL_DESTS_MAX );

  test_net();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
