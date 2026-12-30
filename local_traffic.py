
import socket

with socket.socket() as server:
    server.bind(("127.0.0.1", 8765))
    server.listen()

    for i in range(3):
        with socket.create_connection(
            ("127.0.0.1", 8765)
        ) as client:
            connection, address = server.accept()

            with connection:
                print(f"Local connection {i + 1} successful")

print("Traffic test completed.")
