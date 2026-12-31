#ifndef HEADER_fd_src_disco_shred_fd_shred_qos_h
#define HEADER_fd_src_disco_shred_fd_shred_qos_h

/* fd_shred_qos.h queues incoming shreds by priority class.  Sources of
   invalid shreds are demoted for a while. */

#include "../../util/fd_util.h"
#include "../../ballet/shred/fd_shred.h"

/* Classes, most important first */

#define FD_SHRED_QOS_CLASS_FAST    (0U) /* requested, or skips sigverify */
#define FD_SHRED_QOS_CLASS_LEADER  (1U) /* slot leader */
#define FD_SHRED_QOS_CLASS_STAKED  (2U)
#define FD_SHRED_QOS_CLASS_CHEAP   (3U) /* like FAST, from other sources */
#define FD_SHRED_QOS_CLASS_DEMOTED (4U)
#define FD_SHRED_QOS_CLASS_OTHER   (5U)
#define FD_SHRED_QOS_CLASS_CNT     (6U)
#define FD_SHRED_QOS_CLASS_NONE    FD_SHRED_QOS_CLASS_CNT

/* Classes from FAIR on are LIFO, with stochastic fair queueing by source
   IP */

#define FD_SHRED_QOS_FAIR FD_SHRED_QOS_CLASS_CHEAP

#define FD_SHRED_QOS_FAIR_MAX   (1024UL) /* queue depth */
#define FD_SHRED_QOS_FLOW_CNT   (64UL)
#define FD_SHRED_QOS_DEMOTED_NS (1000000000L)

#define FD_SHRED_QOS_KNOWN_MAX   (1UL<<17) /* power of 2 */
#define FD_SHRED_QOS_DEMOTED_SET (1UL<<10) /* power of 2 */
#define FD_SHRED_QOS_DEMOTED_WAY (8UL)

#define FD_SHRED_QOS_BUF_SZ (FD_SHRED_MAX_SZ+sizeof(uint)) /* with repair nonce */

struct __attribute__((aligned(64))) fd_shred_qos_slot {
  ulong  sig;         /* netmux sig of the frag */
  ulong  tsorig;
  uint   src_ip4;
  uint   nonce;       /* UINT_MAX if none */
  ushort sz;
  uchar  from_repair; /* repair response with a valid nonce */
  uchar  requested;   /* from_repair, or a partial response */
  uchar  cls;
  uint   prev;
  uint   next;
  uchar  buf[ FD_SHRED_QOS_BUF_SZ ] __attribute__((aligned(8)));
};
typedef struct fd_shred_qos_slot fd_shred_qos_slot_t;

struct fd_shred_qos_list {
  uint head; /* oldest */
  uint tail; /* newest */
  uint cnt;
};
typedef struct fd_shred_qos_list fd_shred_qos_list_t;

struct __attribute__((aligned(64))) fd_shred_qos_demoted {
  uint src_ip4[ FD_SHRED_QOS_DEMOTED_WAY ];
  long until  [ FD_SHRED_QOS_DEMOTED_WAY ]; /* in ticks */
};
typedef struct fd_shred_qos_demoted fd_shred_qos_demoted_t;

struct fd_shred_qos_metrics {
  ulong rx_cnt  [ FD_SHRED_QOS_CLASS_CNT ];
  ulong drop_cnt[ FD_SHRED_QOS_CLASS_CNT ];
  ulong demote_cnt;
};
typedef struct fd_shred_qos_metrics fd_shred_qos_metrics_t;

struct __attribute__((aligned(64))) fd_shred_qos {
  fd_shred_qos_slot_t * slot;
  uint                  free;  /* head of the free list */
  uint                  stage; /* slot that receives the next shred */
  ulong                 seed;
  long                  demote_ticks;

  ulong               cls_cnt[ FD_SHRED_QOS_CLASS_CNT ];
  fd_shred_qos_list_t fifo   [ FD_SHRED_QOS_FAIR ];

  struct {
    fd_shred_qos_list_t flow[ FD_SHRED_QOS_FLOW_CNT ];
    ulong               nonempty; /* bit i set if flow i is not empty */
    ulong               next;     /* flow that is served next */
  } fair[ FD_SHRED_QOS_CLASS_CNT-FD_SHRED_QOS_FAIR ];

  fd_shred_qos_metrics_t metrics;

  /* Hash set of staked node IPs (linear probing) */
  ulong known_cnt;
  ulong known_mask;
  uint  known[ FD_SHRED_QOS_KNOWN_MAX ];

  fd_shred_qos_demoted_t demoted[ FD_SHRED_QOS_DEMOTED_SET ];
};
typedef struct fd_shred_qos fd_shred_qos_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST static inline ulong fd_shred_qos_align( void ) { return alignof(fd_shred_qos_t); }

FD_FN_CONST ulong
fd_shred_qos_footprint( ulong slot_cnt );

fd_shred_qos_t *
fd_shred_qos_new( void * mem,
                  ulong  slot_cnt,
                  ulong  seed,
                  double tick_per_ns );

/* fd_shred_qos_known_reset clears the set of staked node IPs and sizes
   it for up to max entries */

void
fd_shred_qos_known_reset( fd_shred_qos_t * qos,
                          ulong            max );

void
fd_shred_qos_known_insert( fd_shred_qos_t * qos,
                           uint             ip4 );

FD_FN_PURE static inline int
fd_shred_qos_is_known( fd_shred_qos_t const * qos,
                       uint                   ip4 ) {
  if( FD_UNLIKELY( !ip4 ) ) return 0;
  for( ulong i=fd_ulong_hash( qos->seed ^ ip4 );; i++ ) {
    uint e = qos->known[ i & qos->known_mask ];
    if( e==ip4 ) return 1;
    if( !e     ) return 0;
  }
}

static inline void
fd_shred_qos_demote( fd_shred_qos_t * qos,
                    uint             ip4,
                    long             now ) {
  fd_shred_qos_demoted_t * e = &qos->demoted[ fd_ulong_hash( ~qos->seed ^ ip4 ) & (FD_SHRED_QOS_DEMOTED_SET-1UL) ];
  ulong way = 0UL; /* first match, or first to expire */
  for( ulong i=0UL; i<FD_SHRED_QOS_DEMOTED_WAY; i++ ) {
    if( e->src_ip4[ i ]==ip4 ) { way = i; break; }
    if( e->until[ i ]<e->until[ way ] ) way = i;
  }
  qos->metrics.demote_cnt += (ulong)( e->src_ip4[ way ]!=ip4 || e->until[ way ]<=now );
  e->src_ip4[ way ] = ip4;
  e->until  [ way ] = now+qos->demote_ticks;
}

FD_FN_PURE static inline int
fd_shred_qos_is_demoted( fd_shred_qos_t const * qos,
                         uint                   ip4,
                         long                   now ) {
  fd_shred_qos_demoted_t const * e = &qos->demoted[ fd_ulong_hash( ~qos->seed ^ ip4 ) & (FD_SHRED_QOS_DEMOTED_SET-1UL) ];
  int demoted = 0;
  for( ulong i=0UL; i<FD_SHRED_QOS_DEMOTED_WAY; i++ ) demoted |= (e->src_ip4[ i ]==ip4) & (now<e->until[ i ]);
  return demoted;
}

FD_FN_PURE static inline ulong
fd_shred_qos_cnt( fd_shred_qos_t const * qos ) {
  ulong cnt = 0UL;
  for( ulong i=0UL; i<FD_SHRED_QOS_CLASS_CNT; i++ ) cnt += qos->cls_cnt[ i ];
  return cnt;
}

/* fd_shred_qos_first returns the first non-empty class, or CLASS_NONE */

FD_FN_PURE static inline uint
fd_shred_qos_first( fd_shred_qos_t const * qos ) {
  uint cls = 0U;
  while( cls<FD_SHRED_QOS_CLASS_CNT && !qos->cls_cnt[ cls ] ) cls++;
  return cls;
}

/* fd_shred_qos_stage returns the slot that push will queue */

static inline fd_shred_qos_slot_t *
fd_shred_qos_stage( fd_shred_qos_t * qos ) {
  return &qos->slot[ qos->stage ];
}

/* fd_shred_qos_push queues the staged slot.  If out of space, drops the
   oldest shred of the last class. */

void
fd_shred_qos_push( fd_shred_qos_t * qos,
                   uint             cls );

/* fd_shred_qos_pop returns NULL if empty.  Release the slot before the
   next pop. */

fd_shred_qos_slot_t *
fd_shred_qos_pop( fd_shred_qos_t * qos );

/* fd_shred_qos_requeue returns a popped slot to the queue */

void
fd_shred_qos_requeue( fd_shred_qos_t *      qos,
                      fd_shred_qos_slot_t * slot,
                      uint                  cls );

void
fd_shred_qos_release( fd_shred_qos_t *      qos,
                      fd_shred_qos_slot_t * slot );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_shred_fd_shred_qos_h */
