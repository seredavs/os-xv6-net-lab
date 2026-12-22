#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "net.h"
#define MAX_PACKETS 16 // Максимум пакетов в очереди - 16
#define MAX_PORTS 100


// xv6's ethernet and IP addresses
// Ethernet и IP адреса xv6
static uint8 local_mac[ETHADDR_LEN] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
static uint32 local_ip = MAKE_IP_ADDR(10, 0, 2, 15);

// qemu host's ethernet address.
// Ethernet адрес хоста qemu.
static uint8 host_mac[ETHADDR_LEN] = { 0x52, 0x55, 0x0a, 0x00, 0x02, 0x02 };

static struct spinlock netlock;

struct udp_port {
  int port;
  int used; // 1 - порт занят (забинжен), 0 - свободен
  int count; // cколько пакетов сейчас лежит в очереди
  int head; // Индекс, откуда забирать пакет (голова)
  int tail; // Индекс, куда класть пакет (хвост)
  char *packets[MAX_PACKETS]; // Сами пакеты (указатели на буферы)
  struct spinlock lock;  // Замок для этого порта
};

// сам массив портов
static struct udp_port ports[MAX_PORTS];

void
netinit(void)
{
  for (int i = 0; i < MAX_PORTS; i++) {
    initlock(&ports[i].lock, "udp_port");
    ports[i].used = 0;
    ports[i].count = 0;
  }
  initlock(&netlock, "netlock");
}


//
// bind(int port)
// prepare to receive UDP packets address to the port,
// i.e. allocate any queues &c needed.
//
// bind(int port)
// подготовиться к приему UDP-пакетов, адресованных на этот порт,
// т.е. выделить все необходимые очереди и т.д.
//
uint64
sys_bind(void)
{
  int port; // сюда кладем номер порта
  argint(0, &port); // достаем номер порта из аргумента

  acquire(&netlock);
  for (int i = 0; i < MAX_PORTS; i++) {
    // проверка, что порт не занят
    if (ports[i].used == 1 && ports[i].port == port) {
      release(&netlock);
      return -1;
    }
  }
  // ищем свободный слот для нового порта
  for (int i = 0; i < MAX_PORTS; i++) {
    // если нашли слот, который не занят
    if (ports[i].used == 0) {
      ports[i].port = port; // записываем номер такого порта
      ports[i].used = 1; // меняем флаг
      ports[i].head = 0; // обнуляем указатели очереди
      ports[i].tail = 0;
      ports[i].count = 0;
      release(&netlock);
      return 0;
    }
  }  
  release(&netlock);
  return -1;
}

//
// unbind(int port)
// release any resources previously created by bind(port);
// from now on UDP packets addressed to port should be dropped.
//
// unbind(int port)
// освободить все ресурсы, ранее созданные bind(port);
// с этого момента UDP-пакеты, адресованные на этот порт, должны отбрасываться.
//
uint64
sys_unbind(void)
{
  //
  // Optional: Your code here.
  // Необязательно: Твой код здесь.
  //

  return 0;
}

//
// recv(int dport, int *src, short *sport, char *buf, int maxlen)
// if there's a received UDP packet already queued that was
// addressed to dport, then return it.
// otherwise wait for such a packet.
//
// sets *src to the IP source address.
// sets *sport to the UDP source port.
// copies up to maxlen bytes of UDP payload to buf.
// returns the number of bytes copied,
// and -1 if there was an error.
//
// dport, *src, and *sport are host byte order.
// bind(dport) must previously have been called.
//
// recv(int dport, int *src, short *sport, char *buf, int maxlen)
// если уже есть принятый UDP-пакет, адресованный на dport, то вернуть его.
// иначе ждать такой пакет.
//
// записывает в *src IP-адрес отправителя.
// записывает в *sport UDP-порт отправителя.
// копирует не более maxlen байт из полезной нагрузки UDP в buf.
// возвращает количество скопированных байт,
// и -1 в случае ошибки.
//
// dport, *src и *sport имеют порядок байтов хоста.
// bind(dport) должен быть вызван заранее.
//
uint64
sys_recv(void) // системный вызов, через который пользовательская программа получает UDP-пакет
{
  // достаём аргументы системного вызова
  int dport;
  uint64 src_addr;
  uint64 sport_addr;
  uint64 buf_addr;
  int maxlen;
  
  // достаем аргументы из системного вызова
  argint(0, &dport);
  argaddr(1, &src_addr);
  argaddr(2, &sport_addr);
  argaddr(3, &buf_addr);
  argint(4, &maxlen);

  // ищем забинженный порт в массиве ports[]
  struct udp_port *p = 0;
  for (int i = 0; i < MAX_PORTS; i++) {
    if (ports[i].used == 1 && ports[i].port == dport) {
      p = &ports[i];
      break;
    }
  }

  if (p == 0) {
    return -1; // порт не найден
  }

  // захватываем замок этого порта
  acquire(&p->lock);

  // ждем, пока появится пакет (если очередь пуста)
  while (p->count == 0) {
    sleep(p, &p->lock);
  }

  // забираем пакет из очереди (головы ее) - получайем на руки укащатель на пакет, который забрали из очереди (набор байтов в памяти: [Ethernet] [IP] [UDP] [Данные])
  char *packet = p->packets[p->head];
  p->head = (p->head + 1) % MAX_PACKETS;
  p->count--;

  release(&p->lock);

  struct eth *eth = (struct eth *)packet;
  struct ip *ip = (struct ip *)(eth + 1);
  struct udp *udp = (struct udp *)(ip + 1);

  int ulen = ntohs(udp->ulen);
  // нужны только данные, вычитаем номер заголовка +  избегаем переполнения
  if (ulen < sizeof(struct udp)) {
    kfree(packet);
    return -1;
  }
  int payload_len = ulen - sizeof(struct udp);
  if (payload_len > maxlen) {
    payload_len = maxlen;
  }

  // копируем данные пакета в буфер программы
  if (copyout(myproc()->pagetable, buf_addr, (char*)(udp + 1), payload_len) < 0) {
    kfree(packet);
    return -1;
  }

  // копируем IP-адрес и порт отправителя
  uint32 ip_src = ntohl(ip->ip_src);
  uint16 udp_sport = ntohs(udp->sport);
  if (copyout(myproc()->pagetable, src_addr, (char*)&ip_src, sizeof(uint32)) < 0 ||
      copyout(myproc()->pagetable, sport_addr, (char*)&udp_sport, sizeof(uint16)) < 0) {
    kfree(packet);
    return -1;
  }

  kfree(packet); // освобождаем память пакета
  return payload_len; // возвращаем количество скопированных байт
}

// This code is lifted from FreeBSD's ping.c, and is copyright by the Regents
// of the University of California.
// Этот код взят из ping.c FreeBSD и является собственностью Regents
// Калифорнийского университета.
static unsigned short
in_cksum(const unsigned char *addr, int len)
{
  int nleft = len;
  const unsigned short *w = (const unsigned short *)addr;
  unsigned int sum = 0;
  unsigned short answer = 0;

  /*
   * Our algorithm is simple, using a 32 bit accumulator (sum), we add
   * sequential 16 bit words to it, and at the end, fold back all the
   * carry bits from the top 16 bits into the lower 16 bits.
   */
  /*
   * Наш алгоритм прост: используем 32-битный аккумулятор (sum), 
   * складываем в него последовательные 16-битные слова, а в конце 
   * сворачиваем все биты переноса из верхних 16 бит в нижние 16 бит.
   */
  while (nleft > 1)  {
    sum += *w++;
    nleft -= 2;
  }

  /* mop up an odd byte, if necessary */
  /* обрабатываем нечетный байт, если нужно */
  if (nleft == 1) {
    *(unsigned char *)(&answer) = *(const unsigned char *)w;
    sum += answer;
  }

  /* add back carry outs from top 16 bits to low 16 bits */
  /* добавляем обратно биты переноса из верхних 16 бит в нижние 16 бит */
  sum = (sum & 0xffff) + (sum >> 16);
  sum += (sum >> 16);
  /* guaranteed now that the lower 16 bits of sum are correct */
  /* теперь гарантируется, что младшие 16 бит суммы верны */

  answer = ~sum; /* truncate to 16 bits */ /* усекаем до 16 бит */
  return answer;
}

//
// send(int sport, int dst, int dport, char *buf, int len)
//
uint64
sys_send(void)
{
  struct proc *p = myproc();
  int sport;
  int dst;
  int dport;
  uint64 bufaddr;
  int len;

  argint(0, &sport);
  argint(1, &dst);
  argint(2, &dport);
  argaddr(3, &bufaddr);
  argint(4, &len);

  int total = len + sizeof(struct eth) + sizeof(struct ip) + sizeof(struct udp);
  if(total > PGSIZE)
    return -1;

  char *buf = kalloc();
  if(buf == 0){
    printf("sys_send: kalloc failed\n");
    return -1;
  }
  memset(buf, 0, PGSIZE);

  struct eth *eth = (struct eth *) buf;
  memmove(eth->dhost, host_mac, ETHADDR_LEN);
  memmove(eth->shost, local_mac, ETHADDR_LEN);
  eth->type = htons(ETHTYPE_IP);

  struct ip *ip = (struct ip *)(eth + 1);
  ip->ip_vhl = 0x45; // version 4, header length 4*5 (версия 4, длина заголовка 4*5)
  ip->ip_tos = 0;
  ip->ip_len = htons(sizeof(struct ip) + sizeof(struct udp) + len);
  ip->ip_id = 0;
  ip->ip_off = 0;
  ip->ip_ttl = 100;
  ip->ip_p = IPPROTO_UDP;
  ip->ip_src = htonl(local_ip);
  ip->ip_dst = htonl(dst);
  ip->ip_sum = in_cksum((unsigned char *)ip, sizeof(*ip));

  struct udp *udp = (struct udp *)(ip + 1);
  udp->sport = htons(sport);
  udp->dport = htons(dport);
  udp->ulen = htons(len + sizeof(struct udp));

  char *payload = (char *)(udp + 1);
  if(copyin(p->pagetable, payload, bufaddr, len) < 0){
    kfree(buf);
    printf("send: copyin failed\n");
    return -1;
  }

  if (e1000_transmit(buf, total) < 0) {
    kfree(buf);
    return -1;
}

return 0;
}

void
ip_rx(char *buf, int len)
{
  // don't delete this printf; make grade depends on it.
  // не удаляй этот printf; на него опирается make grade.
  static int seen_ip = 0;
  if(seen_ip == 0)
    printf("ip_rx: received an IP packet\n");
  seen_ip = 1;

  if (len < sizeof(struct eth) + sizeof(struct ip) + sizeof(struct udp)) {
    kfree(buf);
    return;
  }

  // формат приходящих данных: [ Ethernet заголовок ] [ IP заголовок ] [ UDP заголовок ] [ Данные ]
  struct ip *ip = (struct ip *)(buf + sizeof(struct eth)); // указывает на IP-заголовок
  struct udp *udp = (struct udp *)(ip + 1); // указывает на UDP-заголовок

  // тут вот это "(*ip).ip_p" реализовано чуть иначе 
  if (ip->ip_p != IPPROTO_UDP) { // если поле 6 - TCPб если 17 (константа IPPROTO_UDP) - UDP-пакет
    kfree(buf);
    return;
  }
  
  int dport = ntohs(udp->dport);

  for (int i = 0; i < MAX_PORTS; i++) {
    if (ports[i].used == 1 && ports[i].port == dport) {
      // захват замка этого порта
      acquire(&ports[i].lock);

      if (ports[i].count < MAX_PACKETS) {
        // указатель на пакет кладем в хвост
        ports[i].packets[ports[i].tail] = buf;
        // все сдивигается по кругу
        ports[i].tail = (ports[i].tail + 1) % MAX_PACKETS;
        ports[i].count++;
        // будим ожидающую программу
        wakeup(&ports[i]);
      } else {
        kfree(buf);
      }
      release(&ports[i].lock);
      return;
    }
  }
  kfree(buf);
}

//
// send an ARP reply packet to tell qemu to map
// xv6's ip address to its ethernet address.
// this is the bare minimum needed to persuade
// qemu to send IP packets to xv6; the real ARP
// protocol is more complex.
//
// отправить ARP-ответ, чтобы сообщить qemu о соответствии
// IP-адреса xv6 и его ethernet-адреса.
// это минимум, необходимый для того, чтобы qemu 
// отправлял IP-пакеты в xv6; настоящий протокол ARP сложнее.
//
void
arp_rx(char *inbuf)
{
  static int seen_arp = 0;

  if(seen_arp){
    kfree(inbuf);
    return;
  }
  printf("arp_rx: received an ARP packet\n");
  seen_arp = 1;

  struct eth *ineth = (struct eth *) inbuf;
  struct arp *inarp = (struct arp *) (ineth + 1);

  char *buf = kalloc();
  if(buf == 0)
    panic("send_arp_reply");
  
  struct eth *eth = (struct eth *) buf;
  memmove(eth->dhost, ineth->shost, ETHADDR_LEN); // ethernet destination = query source (назначение в ethernet = источник запроса)
  memmove(eth->shost, local_mac, ETHADDR_LEN); // ethernet source = xv6's ethernet address (источник в ethernet = ethernet-адрес xv6)
  eth->type = htons(ETHTYPE_ARP);

  struct arp *arp = (struct arp *)(eth + 1);
  arp->hrd = htons(ARP_HRD_ETHER);
  arp->pro = htons(ETHTYPE_IP);
  arp->hln = ETHADDR_LEN;
  arp->pln = sizeof(uint32);
  arp->op = htons(ARP_OP_REPLY);

  memmove(arp->sha, local_mac, ETHADDR_LEN);
  arp->sip = htonl(local_ip);
  memmove(arp->tha, ineth->shost, ETHADDR_LEN);
  arp->tip = inarp->sip;

  if (e1000_transmit(buf, sizeof(*eth) + sizeof(*arp)) < 0) {
    kfree(buf);
}

kfree(inbuf);
}

void
net_rx(char *buf, int len)
{
  struct eth *eth = (struct eth *) buf;

  if(len >= sizeof(struct eth) + sizeof(struct arp) &&
     ntohs(eth->type) == ETHTYPE_ARP){
    arp_rx(buf);
  } else if(len >= sizeof(struct eth) + sizeof(struct ip) &&
     ntohs(eth->type) == ETHTYPE_IP){
    ip_rx(buf, len);
  } else {
    kfree(buf);
  }
}
