#include "fd_shred_qos.h"

#define NIL UINT_MAX

ulong
fd_shred_qos_footprint( ulong slot_cnt ) {
  if( FD_UNLIKELY( !slot_cnt || slot_cnt>=UINT_MAX-2UL ) ) return 0UL;
  return sizeof(fd_shred_qos_t) + (slot_cnt+2UL)*sizeof(fd_shred_qos_slot_t); /* +staged +popped */
}

fd_shred_qos_t *
fd_shred_qos_new( void * mem,
                  ulong  slot_cnt,
                  ulong  seed,
                  double tick_per_ns ) {
  fd_shred_qos_t * qos = mem;
  memset( qos, 0, sizeof(fd_shred_qos_t) );
  qos->slot          = (fd_shred_qos_slot_t *)(qos+1);
  qos->seed          = seed;
  qos->demote_ticks = (long)( (double)FD_SHRED_QOS_DEMOTED_NS*tick_per_ns );

  static fd_shred_qos_list_t const empty = { .head=NIL, .tail=NIL };
  for( ulong i=0UL; i<FD_SHRED_QOS_FAIR; i++ ) qos->fifo[ i ] = empty;
  for( ulong i=0UL; i<FD_SHRED_QOS_CLASS_CNT-FD_SHRED_QOS_FAIR; i++ ) {
    for( ulong j=0UL; j<FD_SHRED_QOS_FLOW_CNT; j++ ) qos->fair[ i ].flow[ j ] = empty;
  }

  ulong cnt = slot_cnt+2UL;
  for( ulong i=0UL; i<cnt; i++ ) qos->slot[ i ].next = i+1UL<cnt ? (uint)(i+1UL) : NIL;
  qos->stage = 0U;
  qos->free  = 1U;
  return qos;
}

void
fd_shred_qos_known_reset( fd_shred_qos_t * qos,
                          ulong            max ) {
  ulong cnt = fd_ulong_min( fd_ulong_pow2_up( fd_ulong_max( 4UL*max, 64UL ) ), FD_SHRED_QOS_KNOWN_MAX );
  memset( qos->known, 0, cnt*sizeof(uint) );
  qos->known_cnt  = 0UL;
  qos->known_mask = cnt-1UL;
}

void
fd_shred_qos_known_insert( fd_shred_qos_t * qos,
                           uint             ip4 ) {
  if( FD_UNLIKELY( !ip4 || qos->known_cnt>=qos->known_mask ) ) return; /* keep one empty so that queries end */
  for( ulong i=fd_ulong_hash( qos->seed ^ ip4 );; i++ ) {
    uint * e = &qos->known[ i & qos->known_mask ];
    if( *e==ip4 ) return;
    if( !*e ) {
      *e = ip4;
      qos->known_cnt++;
      return;
    }
  }
}

static inline ulong
flow_idx( fd_shred_qos_t const * qos,
          uint                   src_ip4 ) {
  return fd_ulong_hash( qos->seed + src_ip4 ) & (FD_SHRED_QOS_FLOW_CNT-1UL);
}

static inline fd_shred_qos_list_t *
slot_list( fd_shred_qos_t * qos,
           uint             cls,
           ulong            flow ) {
  return cls<FD_SHRED_QOS_FAIR ? &qos->fifo[ cls ] : &qos->fair[ cls-FD_SHRED_QOS_FAIR ].flow[ flow ];
}

static void
slot_remove( fd_shred_qos_t * qos,
             uint             idx ) {
  fd_shred_qos_slot_t * slot = &qos->slot[ idx ];
  uint                  cls  = slot->cls;
  ulong                 flow = flow_idx( qos, slot->src_ip4 );
  fd_shred_qos_list_t * list = slot_list( qos, cls, flow );
  if( slot->prev==NIL ) list->head = slot->next; else qos->slot[ slot->prev ].next = slot->next;
  if( slot->next==NIL ) list->tail = slot->prev; else qos->slot[ slot->next ].prev = slot->prev;
  list->cnt--;
  qos->cls_cnt[ cls ]--;
  if( cls>=FD_SHRED_QOS_FAIR && !list->cnt ) qos->fair[ cls-FD_SHRED_QOS_FAIR ].nonempty &= ~(1UL<<flow);
}

static void
drop_oldest( fd_shred_qos_t * qos,
             uint             cls ) {
  ulong flow = 0UL;
  if( FD_LIKELY( cls>=FD_SHRED_QOS_FAIR ) ) { /* longest flow */
    fd_shred_qos_list_t const * flows = qos->fair[ cls-FD_SHRED_QOS_FAIR ].flow;
    for( ulong i=1UL; i<FD_SHRED_QOS_FLOW_CNT; i++ ) flow = fd_ulong_if( flows[ i ].cnt>flows[ flow ].cnt, i, flow );
  }
  uint idx = slot_list( qos, cls, flow )->head;
  slot_remove( qos, idx );
  qos->metrics.drop_cnt[ cls ]++;
  fd_shred_qos_release( qos, &qos->slot[ idx ] );
}

static void
slot_append( fd_shred_qos_t * qos,
             uint             idx,
             uint             cls ) {
  fd_shred_qos_slot_t * slot = &qos->slot[ idx ];
  ulong                 flow = flow_idx( qos, slot->src_ip4 );
  fd_shred_qos_list_t * list = slot_list( qos, cls, flow );

  slot->cls  = (uchar)cls;
  slot->next = NIL;
  slot->prev = list->tail;
  if( list->tail==NIL ) list->head = idx; else qos->slot[ list->tail ].next = idx;
  list->tail = idx;
  list->cnt++;
  qos->cls_cnt[ cls ]++;

  if( cls>=FD_SHRED_QOS_FAIR ) {
    qos->fair[ cls-FD_SHRED_QOS_FAIR ].nonempty |= 1UL<<flow;
    if( FD_UNLIKELY( qos->cls_cnt[ cls ]>FD_SHRED_QOS_FAIR_MAX ) ) drop_oldest( qos, cls );
  }
}

void
fd_shred_qos_push( fd_shred_qos_t * qos,
                   uint             cls ) {
  slot_append( qos, qos->stage, cls );

  if( FD_UNLIKELY( qos->free==NIL ) ) {
    uint victim = FD_SHRED_QOS_CLASS_CNT-1U;
    while( !qos->cls_cnt[ victim ] ) victim--;
    drop_oldest( qos, victim );
  }
  qos->stage = qos->free;
  qos->free  = qos->slot[ qos->stage ].next;
}

void
fd_shred_qos_requeue( fd_shred_qos_t *      qos,
                      fd_shred_qos_slot_t * slot,
                      uint                  cls ) {
  slot_append( qos, (uint)( slot-qos->slot ), cls );
}

fd_shred_qos_slot_t *
fd_shred_qos_pop( fd_shred_qos_t * qos ) {
  uint cls = fd_shred_qos_first( qos );
  if( FD_UNLIKELY( cls==FD_SHRED_QOS_CLASS_NONE ) ) return NULL;

  uint idx;
  if( FD_LIKELY( cls<FD_SHRED_QOS_FAIR ) ) {
    idx = qos->fifo[ cls ].head;
  } else {
    ulong next = qos->fair[ cls-FD_SHRED_QOS_FAIR ].next;
    ulong bits = fd_ulong_rotate_right( qos->fair[ cls-FD_SHRED_QOS_FAIR ].nonempty, (int)next );
    ulong flow = ( next+(ulong)fd_ulong_find_lsb( bits ) ) & (FD_SHRED_QOS_FLOW_CNT-1UL);
    qos->fair[ cls-FD_SHRED_QOS_FAIR ].next = (flow+1UL) & (FD_SHRED_QOS_FLOW_CNT-1UL);
    idx = qos->fair[ cls-FD_SHRED_QOS_FAIR ].flow[ flow ].tail;
  }
  slot_remove( qos, idx );
  return &qos->slot[ idx ];
}

void
fd_shred_qos_release( fd_shred_qos_t *      qos,
                      fd_shred_qos_slot_t * slot ) {
  slot->next = qos->free;
  qos->free  = (uint)( slot-qos->slot );
}
