Hardened Container Stack

Wie lässt sich prüfen, welche Container-Einstellungen für den laufenden Prozess tatsächlich gelten? Für dieses Projekt habe ich einen kleinen Go-HTTP-Dienst mit einer überprüfbaren Docker-Compose-Konfiguration gebaut.

Ein mehrstufiger Build erzeugt dieselbe statische Binärdatei für ein Vergleichsimage mit Build-Werkzeugen und ein minimales Scratch-Image. Der Dienst läuft mit einer festen Benutzer-ID ohne Root-Rechte, einem schreibgeschützten Root-Dateisystem, entfernten Linux-Capabilities und gesetzten Ressourcenlimits.

Ein lokaler Prüfmodus liest die wirksamen Einstellungen des Prozesses und der cgroups aus. Ein isolierter Test beobachtet die HTTP-Healthchecks während einer kontrollierten Unterbrechung und nach der Wiederaufnahme. Die Dokumentation beschreibt außerdem den Vergleich unabhängiger Builds, die gemessenen Image-Größen und den Schwachstellenscan mit Trivy.

Das Beispiel eignet sich für Teams, die Container-Härtung praktisch nachvollziehen und ihre Annahmen vor dem Einsatz einer neuen Konfiguration prüfen möchten.

#Docker #Go #ContainerSecurity #DevSecOps #SoftwareEngineering
