import socket
import struct


def extract_bits(word: int, position: int, width: int) -> int:
    # flags >> 15       flags // 2**15
    # x & 1         x % 2
    # x & 0xF       x % 16
    return (word // (2 ** position)) % (2 ** width)


def dns_error(rcode: int, description: str) -> ValueError:
    err = ValueError(f"DNS error (RCODE {rcode}): {description}")
    err.rcode = rcode
    return err


def make_flags(qr: int, rd: int, ra: int, rcode: int) -> int:
    """Собрать 16-битное поле флагов DNS-сообщения."""
    return (
        (2**15 if qr else 0) # бит 15 = 1 (QR=1 сообщение является ответом)
        + (2**8 if rd else 0) # бит 8  = 1 (RD=1 клиент просил рекурсию)
        + (2**7 if ra else 0) # бит 7  = 1 (RA=1 сервер поддерживает рекурсию)
        + (rcode % 2**4) # младшие 4 бита RCODE
    )


def pack_header(qid: int, flags: int, qd: int, an: int, ns: int, ar: int) -> bytes:
    """Упаковать 12-байтный DNS-заголовок."""
    return struct.pack("!HHHHHH", qid, flags, qd, an, ns, ar)


def read_qname(data: bytes, offset: int):
    """Декодировать DNS-имя начиная с offset.
    Возвращает (имя, offset сразу после имени)
    """
    labels = []
    while True:
        # [7] e x a m p l e [3] c o m [0]
        size = data[offset]
        if size == 0:
            return ".".join(labels), offset + 1
        if size >= 64: # compression pointer (старшие 2 бита = 11)
            return ".".join(labels), offset + 2
        offset += 1
        labels.append(data[offset : offset + size].decode("ascii", errors="ignore"))
        offset += size


def skip_qname(data: bytes, offset: int) -> int:
    """Вернуть offset сразу после DNS-имени."""
    while True:
        size = data[offset]
        if size == 0:
            return offset + 1
        if size >= 64: # compression pointer (старшие 2 бита = 11)
            return offset + 2
        offset += 1 + size


class ParsedQuery:
    def __init__(self, raw_data: bytes):
        self.raw_data = raw_data
        if len(raw_data) < 12:
            raise dns_error(1, "пакет короче 12-байтного DNS-заголовка")

        hdr = struct.unpack("!HHHHHH", raw_data[:12]) # 6 раз считали по 2 беззнак байта
        self.id = hdr[0]
        flags = hdr[1]
        self.qdcount = hdr[2]

        self.qr = extract_bits(flags, 15, 1) # бит 15 - QR
        self.opcode = extract_bits(flags, 11, 4) # биты 14..11 - OPCODE (4 бита)
        self.rd = extract_bits(flags, 8, 1) # бит 8 - RD

        if self.qr != 0: # 0 - запрос, 1 - ответ
            raise dns_error(0, "получен ответ, а не запрос")
        if self.opcode != 0:
            raise dns_error(4, f"opcode {self.opcode} не поддерживается, ожидался 0 (QUERY)")
        if self.qdcount != 1:
            raise dns_error(1, f"ожидался 1 вопрос, пришло {self.qdcount}")

        self.domain_name, name_end = read_qname(raw_data, 12)
        self.qtype, self.qclass = struct.unpack(
            "!HH", raw_data[name_end : name_end + 4]
        )
        self.question_end = name_end + 4

        if self.qtype != 1 or self.qclass != 1:
            # тип записи: 1 - IPv4-адрес (не AAAA (28), MX (15), TXT (16))
            # класс записи: 1 - Internet (не CH (3))
            raise dns_error(
                4,
                f"qtype={self.qtype}/qclass={self.qclass} не поддерживается, нужен A/IN",
            )

        self.question_section = raw_data[12 : self.question_end]


class DNSServer:
    ROOT_SERVER_IP = "192.5.5.241"
    PORT = 53 # На этот порт dig/nslookup шлют запросы по умолчанию
    MAX_PACKET = 512
    TIMEOUT = 2.5
    HOPS = 15
    ANSWER_TTL = 300

    def __init__(self, host: str):
        self.host = host
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Address Family = Internet (ipv4), Socket Type = Datagram (udp)
        self.socket.bind((self.host, self.PORT))
        # привязка соекта к адерсу и порту

    def run(self):
        print(f"DNS server listening on {self.host}:{self.PORT}")
        while True:
            try:
                packet, addr = self.socket.recvfrom(self.MAX_PACKET)
                # addr - [ip,port] отправителя
                if len(packet) < 12:
                    # ID (2) | FLAGS (2) | QDCOUNT (2) | ANCOUNT (2) | NSCOUNT (2) | ARCOUNT (2)
                    continue
                self._dispatch(packet, addr)
            except Exception as exc:
                print(f"! server error: {exc}")

    def _dispatch(self, packet: bytes, client_addr):
        try:
            query = ParsedQuery(packet)
        except ValueError as exc:
            # если пакет невалиден - показываем rcode
            self._reply_malformed(packet, client_addr, exc)
            return
        except Exception as exc:
            # битый пакет - не распрасить
            print(f"! packet parse error: {exc}")
            return

        print(f"-> '{query.domain_name}' from {client_addr[0]}")

        try:
            if ".multiply." in query.domain_name:
                ip = self._solve_multiply(query.domain_name)
                self.socket.sendto(self._reply_ok(query, ip), client_addr)
                print(f"<- multiply '{query.domain_name}' -> {ip}")
                return

            ip = self._resolve(query, packet)
            if ip:
                self.socket.sendto(self._reply_ok(query, ip), client_addr)
                print(f"<- '{query.domain_name}' -> {ip}")
            else:
                self.socket.sendto(self._reply_failure(query, 2), client_addr)
                print(f"! SERVFAIL for '{query.domain_name}'")
        except Exception as exc:
            print(f"! processing error: {exc}")

    @staticmethod
    def _solve_multiply(domain_name: str) -> str:
        """Для имён с '.multiply.' вернуть 127.0.0.X, где X — произведение
        чисел перед '.multiply.' по модулю 256."""
        head = domain_name.split(".multiply.")[0]
        product = 1
        for token in head.split("."):
            if token.isdigit():
                product = (product * int(token)) % 256
        return f"127.0.0.{product}"

    def _resolve(self, query: ParsedQuery, query_packet: bytes):
        """Идти по рефералам от корня, пока не найдём A-запись."""
        server = self.ROOT_SERVER_IP
        print(f"resolving '{query.domain_name}' from {server}")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out_sock:
            out_sock.settimeout(self.TIMEOUT)
            for _ in range(self.HOPS):
                try:
                    out_sock.sendto(query_packet, (server, self.PORT))
                    reply, _ = out_sock.recvfrom(self.MAX_PACKET)
                except socket.timeout:
                    print(f"timeout from {server}")
                    return None

                answer_ip, referral_ip = self._decode_upstream(reply)
                if answer_ip: # искомый айпишник (а-запись)
                    return answer_ip
                if not referral_ip: # сервер не знает ответа, но прислал реферал - IP следующего NS, к которому идти
                    return None
                server = referral_ip
        return None

    @staticmethod
    def _decode_upstream(data: bytes):
        """Достать (answer_ip, referral_ns_ip) из DNS-ответа.
        Любое из полей может быть None."""
        try:
            _id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
            # RCODE — младшие 4 бита поля flags (ширина 4 бита, 2**4 = 16)
            if flags % 16 != 0:
                return None, None

            off = 12
            for _ in range(qd):
                off = skip_qname(data, off) + 4

            for _ in range(an):
                rtype, rclass, rdata, off = DNSServer._read_rr(data, off)
                if rtype == 1 and rclass == 1 and len(rdata) == 4:
                    return socket.inet_ntoa(rdata), None

            for _ in range(ns):
                _, _, _, off = DNSServer._read_rr(data, off)

            for _ in range(ar):
                rtype, rclass, rdata, off = DNSServer._read_rr(data, off)
                if rtype == 1 and rclass == 1 and len(rdata) == 4:
                    return None, socket.inet_ntoa(rdata)
        except Exception:
            pass
        return None, None

    @staticmethod
    def _read_rr(data: bytes, offset: int):
        """Разобрать одну RR; вернуть (rtype, rclass, rdata, new_offset)."""
        offset = skip_qname(data, offset)
        rtype, rclass, _ttl, rlen = struct.unpack(
            "!HHIH", data[offset : offset + 10]
        )
        rdata = data[offset + 10 : offset + 10 + rlen]
        return rtype, rclass, rdata, offset + 10 + rlen

    def _reply_ok(self, query: ParsedQuery, ip_str: str) -> bytes:
        # RA в исходном поведении повторял RD: при RD=1 ставили RA=1,
        # при RD=0 — RA=0. Сохранено для совместимости.
        flags = make_flags(qr=1, rd=query.rd, ra=query.rd, rcode=0)
        ip_bytes = socket.inet_aton(ip_str)
        answer = (
            query.question_section[:-4]
            + struct.pack(
                "!HHIH", query.qtype, 1, self.ANSWER_TTL, len(ip_bytes)
            )
            + ip_bytes
        )
        header = pack_header(query.id, flags, 1, 1, 0, 0)
        return header + query.question_section + answer

    def _reply_failure(self, query: ParsedQuery, rcode: int) -> bytes:
        flags = make_flags(qr=1, rd=query.rd, ra=0, rcode=rcode)
        header = pack_header(query.id, flags, 1, 0, 0, 0)
        return header + query.question_section

    def _reply_malformed(self, packet: bytes, client_addr, exc: ValueError):
        rcode = getattr(exc, "rcode", None)
        if rcode is None:
            print(f"! non-DNS ValueError: {exc}")
            return
        try:
            req_id = struct.unpack("!H", packet[:2])[0]
            flags_raw = struct.unpack("!H", packet[2:4])[0]
            rd = extract_bits(flags_raw, 8, 1) # бит 8 - RD в исходном запросе
            print(f"! malformed from {client_addr[0]}: {exc}")
            if rcode != 0:
                flags = make_flags(qr=1, rd=rd, ra=0, rcode=rcode)
                reply = pack_header(req_id, flags, 0, 0, 0, 0)
                self.socket.sendto(reply, client_addr)
        except Exception:
            pass


if __name__ == "__main__":
    DNSServer("127.0.0.1").run()
